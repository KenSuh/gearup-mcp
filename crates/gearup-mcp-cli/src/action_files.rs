//! 액션 입력에 로컬 파일을 첨부하고, 응답에 담긴 파일을 검증해 저장한다.
use crate::{
    Result, field,
    local_engines::beneath_root,
    read_opened,
    registry_sync::{Caller, execute_with, input_schema},
    safe_file::{self, Fault, Folder},
    session::Snapshot,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    env,
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
};

/// The most that one attached file may hold before it is encoded. The gateway accepts no more, and
/// at most 7,000,000 characters of Base64.
const MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;
const MAX_PATH_DEPTH: usize = 16;

/// Runs an action for the command line. `attachments` are `<dot.path>=<local file>`. With `out`,
/// the file in the answer is saved there and the answer only describes it.
pub(crate) async fn run(
    mut args: Value,
    attachments: &[String],
    out: Option<&str>,
) -> Result<Value> {
    // An unusable destination has to fail before the action runs, as some run only once. Its folder
    // stays open until the file is saved there.
    let out = out.map(Output::open).transpose()?;
    // The schema and the action belong to the same session, even if somebody signs in meanwhile.
    let snapshot = Snapshot::read()?;
    if !attachments.is_empty() {
        let schema = input_schema(&snapshot, field(&args, "actionId")?)?;
        for attachment in attachments {
            attach(&mut args["input"], &schema, attachment)?;
        }
    }
    let result = execute_with("gearup.run_action", args, Caller::Cli, snapshot).await?;
    match out {
        Some(out) => save(result, &out),
        None => Ok(result),
    }
}

/// With GEARUP_FILE_ROOT set, the files of an action are confined to it like those of MCP callers.
fn confined() -> bool {
    env::var_os("GEARUP_FILE_ROOT").is_some()
}

/// The absolute path of a file that the user named. Nothing is opened yet.
fn locate(path: &str) -> Result<PathBuf> {
    if confined() {
        beneath_root(path)
    } else {
        std::path::absolute(path).map_err(|_| "INVALID_PATH".into())
    }
}

/// The reason for a link in a path. Beneath GEARUP_FILE_ROOT it is the same as for a path that
/// leads out of it, so the answer does not tell what is there.
fn link_refused(otherwise: &'static str) -> &'static str {
    if confined() {
        "PATH_OUTSIDE_ROOT"
    } else {
        otherwise
    }
}

/// Where `--out` leads: a new name or a regular file in a folder that exists and is open.
struct Output {
    folder: Folder,
    name: OsString,
}

impl Output {
    fn open(out: &str) -> Result<Self> {
        let path = locate(out)?;
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err("OUTPUT_PATH_REFUSED".into());
        };
        let folder = Folder::open(parent).map_err(|fault| match fault {
            Fault::Link => link_refused("OUTPUT_PATH_REFUSED"),
            Fault::Missing | Fault::WrongKind => "OUTPUT_DIRECTORY_MISSING",
            Fault::Unanchored => "FOLDER_NOT_SUPPORTED",
            Fault::Failed => "OUTPUT_PATH_REFUSED",
        })?;
        let output = Self {
            folder,
            name: name.to_owned(),
        };
        output
            .folder
            .accepts(&output.name)
            .map_err(|fault| Self::refused(fault, "OUTPUT_PATH_REFUSED"))?;
        Ok(output)
    }

    fn refused(fault: Fault, failed: &'static str) -> &'static str {
        match fault {
            Fault::Link => link_refused("OUTPUT_PATH_REFUSED"),
            Fault::WrongKind => "OUTPUT_PATH_REFUSED",
            Fault::Unanchored => "FOLDER_NOT_SUPPORTED",
            Fault::Missing | Fault::Failed => failed,
        }
    }

    /// Writes a temporary file in the folder and renames it, so there is never half a file.
    fn write(&self, bytes: &[u8]) -> Result<PathBuf> {
        let mut file = self
            .folder
            .temporary()
            .map_err(|fault| Self::refused(fault, "OUTPUT_CREATE_FAILED"))?;
        file.write_all(bytes)
            .and_then(|()| file.as_file().sync_all())
            .map_err(|_| "OUTPUT_WRITE_FAILED")?;
        // Something else may be there since the first check.
        self.folder
            .accepts(&self.name)
            .and_then(|()| self.folder.persist(file, &self.name))
            .map_err(|fault| Self::refused(fault, "OUTPUT_REPLACE_FAILED"))?;
        Ok(self.folder.path().join(&self.name))
    }
}

/// A file in the answer of an action.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FilePayload {
    file_name: String,
    mime_type: String,
    byte_size: u64,
    sha256: String,
    content_base64: String,
}

fn save(result: Value, out: &Output) -> Result<Value> {
    if result.get("contentBase64").is_none() {
        // The action did run, so its answer must not get lost.
        return Ok(json!({"ok":false,"error":"NO_FILE_IN_RESPONSE",
            "detail":"The action ran, but its answer has no file. Nothing was saved",
            "result":result}));
    }
    let file: FilePayload = serde_json::from_value(result).map_err(|_| "INVALID_FILE_RESPONSE")?;
    let bytes = STANDARD
        .decode(&file.content_base64)
        .map_err(|_| "INVALID_FILE_RESPONSE")?;
    if bytes.len() as u64 != file.byte_size {
        return Err("FILE_SIZE_MISMATCH".into());
    }
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    if !sha256.eq_ignore_ascii_case(&file.sha256) {
        return Err("FILE_SHA256_MISMATCH".into());
    }
    let path = out.write(&bytes)?;
    Ok(
        json!({"ok":true,"savedPath":path.display().to_string(),"fileName":file.file_name,
        "mimeType":file.mime_type,"byteSize":file.byte_size,"sha256":sha256}),
    )
}

fn attach(input: &mut Value, schema: &Value, attachment: &str) -> Result<()> {
    let (target, file) = attachment
        .split_once('=')
        .filter(|(_, file)| !file.is_empty())
        .ok_or("INVALID_ATTACHMENT")?;
    let target = target_path(target)?;
    let place = slot(input, &target)?;
    let (name, bytes) = read_attachment(file)?;
    *place = json!({
        "fileName":name,
        "mimeType":mime_type(&name, &bytes),
        "byteSize":bytes.len(),
        "sha256":format!("{:x}", Sha256::digest(&bytes)),
        "contentBase64":STANDARD.encode(&bytes),
    });
    // Most actions take a file without its size and digest, and refuse keys they do not know.
    let unwanted = unwanted_metadata(schema, input, &target);
    let mut file = input;
    for part in &target {
        file = match index(part) {
            Some(i) if file.is_array() => &mut file[i],
            _ => &mut file[*part],
        };
    }
    if let Some(fields) = file.as_object_mut() {
        fields.retain(|key, _| !unwanted.contains(&key.as_str()));
    }
    Ok(())
}

/// The names in a dot path. Names with a meaning in JavaScript are refused, as the gateway runs it.
fn target_path(path: &str) -> Result<Vec<&str>> {
    let parts: Vec<_> = path.split('.').collect();
    let valid = |part: &&str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && !matches!(*part, "__proto__" | "constructor" | "prototype")
    };
    if parts.len() > MAX_PATH_DEPTH || !parts.iter().all(valid) {
        return Err("INVALID_ATTACHMENT_PATH".into());
    }
    Ok(parts)
}

fn index(part: &str) -> Option<usize> {
    part.parse().ok().filter(|i: &usize| i.to_string() == part)
}

/// The empty place in `input` that `path` names. Missing objects and lists on the way are created.
/// A number is the place in a list, which can only grow at its end.
fn slot<'a>(input: &'a mut Value, path: &[&str]) -> Result<&'a mut Value> {
    let mut at = input;
    for part in path {
        if at.is_null() {
            *at = match index(part) {
                Some(_) => json!([]),
                None => json!({}),
            };
        }
        at = match at {
            Value::Object(fields) => fields.entry(*part).or_insert(Value::Null),
            Value::Array(items) => {
                let i = index(part)
                    .filter(|i| *i <= items.len())
                    .ok_or("INVALID_ATTACHMENT_PATH")?;
                if i == items.len() {
                    items.push(Value::Null);
                }
                &mut items[i]
            }
            _ => return Err("INVALID_ATTACHMENT_PATH".into()),
        };
    }
    if !at.is_null() {
        return Err("ATTACHMENT_CONFLICT".into());
    }
    Ok(at)
}

/// The keys of an attached file that only describe it. They are the only ones to leave out.
const METADATA: [&str; 2] = ["byteSize", "sha256"];

/// The metadata to leave out of the file at `path`, as little as `schema` allows. All of it, if the
/// schema refuses the input in every case or cannot be followed.
fn unwanted_metadata(schema: &Value, input: &Value, path: &[&str]) -> &'static [&'static str] {
    const CHOICES: [&[&str]; 4] = [&[], &["sha256"], &["byteSize"], &METADATA];
    let verdicts = CHOICES.map(|omitted| {
        let fit = Fit {
            root: schema,
            omitted,
            left: Cell::new(MAX_SCHEMA_STEPS),
        };
        fit.judge(schema, input, Some(path), &mut vec![], 0)
    });
    // What may fit two branches of a `oneOf` is only taken if nothing else is better.
    [Verdict::Maybe, Verdict::Doubtful]
        .into_iter()
        .find_map(|least| verdicts.iter().position(|verdict| *verdict >= least))
        .map_or(&METADATA, |i| CHOICES[i])
}

/// How many schemas may be inside each other, also through references.
const MAX_SCHEMA_DEPTH: usize = 64;
/// References can name the same schema again and again without a cycle, so the work has a limit too.
const MAX_SCHEMA_STEPS: usize = 10_000;

/// The keywords that `Fit` reads, and those that refuse nothing.
const KNOWN_KEYWORDS: [&str; 24] = [
    "$comment",
    "$defs",
    "$id",
    "$ref",
    "$schema",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "default",
    "definitions",
    "deprecated",
    "description",
    "enum",
    "examples",
    "items",
    "not",
    "oneOf",
    "prefixItems",
    "properties",
    "readOnly",
    "required",
    "title",
    "type",
];

/// What a schema says about a value, from worst to best. All of several schemas say what the worst
/// one says, and any of them what the best one says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    /// It refuses the value.
    No,
    /// It cannot be followed, so it does not count as fitting.
    Lost,
    /// The value may fit more than one branch of a `oneOf`.
    Doubtful,
    /// Nothing that was read refuses the value, but there is something that was not read.
    Maybe,
    Yes,
}

impl Verdict {
    /// What `not` makes of it.
    fn negated(self) -> Self {
        match self {
            Self::No => Self::Yes,
            Self::Yes => Self::No,
            other => other,
        }
    }

    /// What `oneOf` makes of its branches: exactly one has to fit.
    fn exactly_one(branches: &[Self]) -> Self {
        let count = |verdict| branches.iter().filter(|branch| **branch == verdict).count();
        let sure = count(Self::Yes);
        let possible = sure + count(Self::Maybe) + count(Self::Doubtful);
        if sure > 1 {
            Self::No
        } else if count(Self::Lost) > 0 {
            // It may be a second one that fits.
            Self::Lost
        } else if possible > 1 {
            Self::Doubtful
        } else {
            // The only one that can fit, if there is one.
            branches.iter().copied().max().unwrap_or(Self::No)
        }
    }
}

/// Looks at the parts of a JSON Schema that decide on the keys of one object in an input. It is not
/// a validator: limits such as `pattern` are left to the gateway and only make the verdict unsure.
struct Fit<'a> {
    root: &'a Value,
    omitted: &'a [&'a str],
    left: Cell<usize>,
}

impl<'a> Fit<'a> {
    /// What `schema` says about `value`. `path` leads from there to the file, and is `None` beside it
    /// and for what is in it. `refs` are the references that led to this schema for the same value,
    /// so meeting one again is a cycle.
    fn judge(
        &self,
        schema: &'a Value,
        value: &Value,
        path: Option<&[&str]>,
        refs: &mut Vec<&'a str>,
        depth: usize,
    ) -> Verdict {
        let Some(left) = self.left.get().checked_sub(1) else {
            return Verdict::Lost;
        };
        self.left.set(left);
        if depth > MAX_SCHEMA_DEPTH {
            return Verdict::Lost;
        }
        let rules = match schema {
            Value::Object(rules) => rules,
            Value::Bool(true) => return Verdict::Yes,
            Value::Bool(false) => return Verdict::No,
            _ => return Verdict::Maybe,
        };
        let fits_type = match rules.get("type") {
            Some(Value::String(name)) => has_type(value, name),
            Some(Value::Array(names)) => names
                .iter()
                .filter_map(Value::as_str)
                .any(|name| has_type(value, name)),
            _ => true,
        };
        if !fits_type || !fits_constant(schema, value) {
            return Verdict::No;
        }
        let all_known = rules
            .keys()
            .all(|key| KNOWN_KEYWORDS.contains(&key.as_str()));
        let mut verdict = if all_known {
            Verdict::Yes
        } else {
            Verdict::Maybe
        };
        if let Some(Value::String(pointer)) = rules.get("$ref") {
            let target = self
                .resolve(pointer)
                .filter(|_| !refs.contains(&&**pointer));
            verdict = verdict.min(match target {
                Some(target) => {
                    refs.push(pointer);
                    let verdict = self.judge(target, value, path, refs, depth + 1);
                    refs.pop();
                    verdict
                }
                None => Verdict::Lost,
            });
        }
        let mut branches = |key: &str| -> Option<Vec<Verdict>> {
            let branches = rules.get(key)?.as_array()?.iter();
            let judged = branches.map(|schema| self.judge(schema, value, path, refs, depth + 1));
            Some(judged.collect())
        };
        // Every branch has to agree.
        if let Some(all) = branches("allOf") {
            verdict = all.into_iter().fold(verdict, Verdict::min);
        }
        // One branch has to accept the whole value. Two that each accept a part are not enough.
        if let Some(any) = branches("anyOf") {
            verdict = verdict.min(any.into_iter().max().unwrap_or(Verdict::No));
        }
        if let Some(one) = branches("oneOf") {
            verdict = verdict.min(Verdict::exactly_one(&one));
        }
        if let Some(not) = rules.get("not") {
            let refused = self.judge(not, value, path, refs, depth + 1);
            verdict = verdict.min(refused.negated());
        }
        verdict.min(match (value, path) {
            (Value::Object(fields), Some(path)) => self.judge_fields(rules, fields, path, depth),
            (Value::Array(items), Some([part, rest @ ..])) => {
                let item = index(part).and_then(|i| Some((i, items.get(i)?)));
                let rule = item.and_then(|(i, _)| {
                    let first = rules.get("prefixItems").and_then(|list| list.get(i));
                    first.or_else(|| rules.get("items"))
                });
                match (item, rule) {
                    (Some((_, item)), Some(rule)) => self
                        .judge(rule, item, Some(rest), &mut vec![], depth + 1)
                        .min(Verdict::Maybe),
                    _ => Verdict::Maybe,
                }
            }
            // What is in there has nothing to do with the file.
            (Value::Object(_) | Value::Array(_), _) => Verdict::Maybe,
            _ => Verdict::Yes,
        })
    }

    fn judge_fields(
        &self,
        rules: &'a Map<String, Value>,
        fields: &Map<String, Value>,
        path: &[&str],
        depth: usize,
    ) -> Verdict {
        let in_file = path.is_empty();
        let omitted = |key: &str| in_file && self.omitted.contains(&key);
        // Further up, something that is still missing may be the next attachment.
        let mut verdict = if in_file {
            Verdict::Yes
        } else {
            Verdict::Maybe
        };
        if in_file
            && let Some(required) = rules.get("required").and_then(Value::as_array)
            && !required
                .iter()
                .filter_map(Value::as_str)
                .all(|key| fields.contains_key(key) && !omitted(key))
        {
            return Verdict::No;
        }
        for (key, value) in fields.iter().filter(|(key, _)| !omitted(key)) {
            let next = match path {
                [part, rest @ ..] if part == key => Some(rest),
                _ => None,
            };
            let known = rules.get("properties").and_then(|known| known.get(key));
            let found = known
                .or_else(|| rules.get("additionalProperties"))
                .map_or(Verdict::Yes, |rule| {
                    self.judge(rule, value, next, &mut vec![], depth + 1)
                });
            // Patterns are not read, so they only speak for keys that nothing is decided about.
            let pattern = known.is_none() && rules.contains_key("patternProperties");
            verdict = verdict.min(match found {
                Verdict::No if pattern => {
                    if next.is_some() || (in_file && METADATA.contains(&key.as_str())) {
                        Verdict::Lost
                    } else {
                        Verdict::Maybe
                    }
                }
                found => found,
            });
        }
        verdict
    }

    /// Follows a reference within the schema. Others are unknown here.
    fn resolve(&self, reference: &str) -> Option<&'a Value> {
        self.root.pointer(reference.strip_prefix('#')?)
    }
}

/// Whether the value has this type of JSON Schema. A whole number may be written as 1.0.
fn has_type(value: &Value, name: &str) -> bool {
    match value {
        Value::Null => name == "null",
        Value::Bool(_) => name == "boolean",
        Value::Number(number) => {
            name == "number"
                || (name == "integer"
                    && (number.is_i64()
                        || number.is_u64()
                        || number.as_f64().is_some_and(|number| number.fract() == 0.0)))
        }
        Value::String(_) => name == "string",
        Value::Array(_) => name == "array",
        Value::Object(_) => name == "object",
    }
}

/// Tells the branches of a union apart by a field with a fixed value.
fn fits_constant(schema: &Value, value: &Value) -> bool {
    schema.get("const").is_none_or(|constant| constant == value)
        && schema["enum"]
            .as_array()
            .is_none_or(|allowed| allowed.contains(value))
}

fn read_attachment(file: &str) -> Result<(String, Vec<u8>)> {
    let path = locate(file)?;
    // A folder or device is refused unopened, as opening some of these would block.
    let opened = safe_file::open_file(&path).map_err(|fault| match fault {
        Fault::Link => link_refused("ATTACHMENT_REFUSED"),
        Fault::WrongKind => "ATTACHMENT_REFUSED",
        Fault::Unanchored => "FOLDER_NOT_SUPPORTED",
        Fault::Missing | Fault::Failed => "INPUT_OPEN_FAILED",
    })?;
    let size = opened.metadata().map_err(|_| "INPUT_OPEN_FAILED")?.len();
    if size > MAX_ATTACHMENT_BYTES as u64 {
        return Err("ATTACHMENT_TOO_LARGE".into());
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("INVALID_PATH")?
        .to_owned();
    let bytes = read_opened(opened, MAX_ATTACHMENT_BYTES)?;
    if bytes.is_empty() {
        return Err("ATTACHMENT_EMPTY".into());
    }
    Ok((name, bytes))
}

/// The type of a file from its first bytes. The name only tells apart formats that share them, and
/// plain text, which has none. A name that the bytes contradict is never believed.
fn mime_type(name: &str, bytes: &[u8]) -> &'static str {
    const UNKNOWN: &str = "application/octet-stream";
    let extension = Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if bytes.starts_with(b"%PDF-") {
        "application/pdf"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "image/gif"
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        "image/webp"
    } else if bytes.get(4..8) == Some(b"ftyp") && extension == "mp4" {
        "video/mp4"
    } else if bytes.starts_with(b"PK\x03\x04") {
        match extension.as_str() {
            "hwpx" => "application/hwp+zip",
            "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            _ => "application/zip",
        }
    } else if bytes.starts_with(b"\xd0\xcf\x11\xe0") && extension == "hwp" {
        "application/x-hwp"
    } else if std::str::from_utf8(bytes).is_ok_and(|text| !text.contains('\0')) {
        match extension.as_str() {
            "txt" => "text/plain",
            "csv" => "text/csv",
            "json" => "application/json",
            _ => UNKNOWN,
        }
    } else {
        UNKNOWN
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    fn reason<T: std::fmt::Debug>(result: Result<T>) -> String {
        match result {
            Err(Error::Local(reason)) => reason,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_dot_path_has_plain_names_only() {
        assert_eq!(target_path("a.b_c.0").unwrap(), ["a", "b_c", "0"]);
        let deep = ["a"; MAX_PATH_DEPTH + 1].join(".");
        for path in [
            "",
            ".",
            "a.",
            ".a",
            "a..b",
            "a b",
            "a[0]",
            "__proto__.a",
            "a.constructor",
            "a.prototype.b",
            &deep,
        ] {
            assert_eq!(
                reason(target_path(path)),
                "INVALID_ATTACHMENT_PATH",
                "{path}"
            );
        }
    }

    #[test]
    fn a_slot_is_created_but_never_overwritten() {
        let mut input = json!({"a":{"b":1},"list":[1]});
        for (path, expected) in [
            (&["a", "c"][..], Ok(())),
            (&["new", "0", "file"], Ok(())),
            (&["list", "1"], Ok(())),
            (&["a", "b"], Err("ATTACHMENT_CONFLICT")),
            (&["a", "b", "c"], Err("INVALID_ATTACHMENT_PATH")),
            (&["list", "9"], Err("INVALID_ATTACHMENT_PATH")),
            (&["list", "01"], Err("INVALID_ATTACHMENT_PATH")),
            (&["list", "x"], Err("INVALID_ATTACHMENT_PATH")),
        ] {
            match (slot(&mut input, path), expected) {
                (Ok(slot), Ok(())) => *slot = json!("file"),
                (result, Err(expected)) => assert_eq!(reason(result), expected, "{path:?}"),
                (result, _) => panic!("{path:?} {result:?}"),
            }
        }
        assert_eq!(
            input,
            json!({"a":{"b":1,"c":"file"},"list":[1,"file"],"new":[{"file":"file"}]})
        );
    }

    /// A closed schema for a file with these keys besides the three that every file has.
    fn closed(extra: &[&str]) -> Value {
        let mut schema = json!({"type":"object","properties":
            {"fileName":{},"mimeType":{},"contentBase64":{}},"additionalProperties":false});
        for key in extra {
            schema["properties"][key] = json!({});
        }
        schema
    }

    /// The metadata that stays in a file at `path`.
    fn kept(schema: &Value, mut input: Value, path: &[&str]) -> Vec<&'static str> {
        *slot(&mut input, path).unwrap() = json!({"fileName":"a.png","mimeType":"image/png",
            "byteSize":1,"sha256":"0","contentBase64":"AA=="});
        let unwanted = unwanted_metadata(schema, &input, path);
        let kept = METADATA.into_iter().filter(|key| !unwanted.contains(key));
        kept.collect()
    }

    fn kept_in(file: Value) -> Vec<&'static str> {
        let schema = json!({"type":"object","properties":{"file":file}});
        kept(&schema, json!({}), &["file"])
    }

    const BOTH: [&str; 2] = METADATA;
    const NONE: [&str; 0] = [];

    #[test]
    fn only_a_closed_schema_refuses_metadata() {
        for (file, expected) in [
            (closed(&[]), &NONE[..]),
            (closed(&["sha256"]), &["sha256"]),
            (closed(&["byteSize"]), &["byteSize"]),
            (closed(&BOTH), &BOTH),
            (json!({"properties":{"fileName":{}}}), &BOTH),
            (json!({"type":"object"}), &BOTH),
            (json!(true), &BOTH),
            (json!({"properties":{"sha256":{"not":{}}}}), &["byteSize"]),
            (json!({"properties":{"sha256":false}}), &["byteSize"]),
            // Required and forbidden cannot both hold, so nothing fits and only the file stays.
            (
                json!({"required":["sha256"],"properties":{"sha256":false}}),
                &NONE,
            ),
        ] {
            assert_eq!(kept_in(file.clone()), expected, "{file}");
        }
        assert_eq!(kept(&json!({}), json!({}), &["file"]), BOTH);
        let list = json!({"properties":{"files":{"type":"array","items":closed(&[])}}});
        assert_eq!(kept(&list, json!({}), &["files", "0"]), NONE);
        let map = json!({"properties":{"files":{"additionalProperties":closed(&[])}}});
        assert_eq!(kept(&map, json!({}), &["files", "a"]), NONE);
    }

    #[test]
    fn every_branch_of_all_of_has_to_permit_metadata() {
        let open = json!({"type":"object","properties":{"sha256":{},"byteSize":{}}});
        for (all, expected) in [
            (json!([open, closed(&["byteSize"])]), &["byteSize"][..]),
            (json!([closed(&["byteSize"]), open]), &["byteSize"]),
            (json!([closed(&["byteSize"]), closed(&["sha256"])]), &NONE),
            (json!([closed(&BOTH), closed(&BOTH)]), &BOTH),
            (json!([open, {"allOf":[open, closed(&[])]}]), &NONE),
        ] {
            assert_eq!(kept_in(json!({"allOf":all})), expected, "{all}");
        }
        // The same holds further up, where each branch describes the whole input.
        let input = |file: Value| json!({"properties":{"file":file}});
        let schema = json!({"allOf":[input(open.clone()), input(closed(&[]))]});
        assert_eq!(kept(&schema, json!({}), &["file"]), NONE);
        // Keys beside `allOf` are one more branch.
        let mut beside = closed(&[]);
        beside["allOf"] = json!([open]);
        assert_eq!(kept_in(beside), NONE);
    }

    #[test]
    fn metadata_fits_one_whole_branch_of_a_union() {
        for key in ["anyOf", "oneOf"] {
            for (any, expected) in [
                (json!([closed(&[]), closed(&BOTH)]), &BOTH[..]),
                (json!([closed(&[]), closed(&[])]), &NONE),
                // Neither branch takes both, although each key is in one of them.
                (
                    json!([closed(&["sha256"]), closed(&["byteSize"])]),
                    &["byteSize"],
                ),
                // A branch for something else than a file does not count.
                (
                    json!([{"properties":{"url":{},"sha256":{}},"additionalProperties":false},
                        {"type":"string"}, {"type":"null"}, closed(&[])]),
                    &NONE,
                ),
            ] {
                assert_eq!(kept_in(json!({key:any})), expected, "{key} {any}");
            }
        }
        let branch = |kind: &str, file: Value| json!({"properties":{"kind":{"const":kind},"file":file},"additionalProperties":false});
        let schema = json!({"oneOf":[branch("a", closed(&BOTH)), branch("b", closed(&[]))]});
        assert_eq!(kept(&schema, json!({"kind":"a"}), &["file"]), BOTH);
        assert_eq!(kept(&schema, json!({"kind":"b"}), &["file"]), NONE);
    }

    #[test]
    fn one_of_takes_exactly_one_branch() {
        let needs = json!({"required":["sha256"]});
        let object = json!({"type":"object"});
        for (one, expected) in [
            // With the digest both branches fit, and without it only the first one does.
            (json!([object, needs]), &["byteSize"][..]),
            (json!([needs, object]), &["byteSize"]),
            (json!([closed(&["byteSize"]), closed(&BOTH)]), &BOTH),
            (json!([object, {"$ref":"#/$defs/needs"}]), &["byteSize"]),
            (json!([object, {"oneOf":[needs, false]}]), &["byteSize"]),
            (json!([object, {"not":needs}]), &["sha256", "byteSize"]),
            (json!([object, object]), &NONE),
            (json!([object, false]), &BOTH),
            (json!([]), &NONE),
            // A branch that is not read to its end may be a second one that fits.
            (json!([{"minProperties":1}, needs]), &["byteSize"]),
            (json!([{"minProperties":1}, {"maxProperties":1}]), &BOTH),
            (json!([object, {"$ref":"#/$defs/missing"}]), &NONE),
        ] {
            let schema = json!({"properties":{"file":{"oneOf":one}},"$defs":{"needs":needs}});
            let mut kept = kept(&schema, json!({}), &["file"]);
            let mut expected = expected.to_vec();
            kept.sort_unstable();
            expected.sort_unstable();
            assert_eq!(kept, expected, "{one}");
        }
        // The same holds further up, where another attachment can still tell the branches apart.
        let input = |file: &Value| json!({"properties":{"file":file}});
        let schema = json!({"oneOf":[input(&object), input(&needs)]});
        assert_eq!(kept(&schema, json!({}), &["file"]), ["byteSize"]);
        let either = |key: &str| json!({"properties":{"file":closed(&BOTH),key:{}},"additionalProperties":false});
        let schema = json!({"oneOf":[either("a"), either("b")]});
        assert_eq!(kept(&schema, json!({}), &["file"]), BOTH);
    }

    /// Leaving out both keys is a choice like the others, and comes before any that is in doubt.
    #[test]
    fn a_sure_choice_comes_before_a_doubtful_one() {
        let needs = |key: &str| json!({"properties":{"file":{"required":[key]}}});
        // With both keys three branches fit, with one of them two, and without them only the first.
        let schema = json!({"oneOf":[{}, needs("sha256"), needs("byteSize")]});
        assert_eq!(kept(&schema, json!({}), &["file"]), NONE);
        let file = json!({"oneOf":[{}, {"required":["sha256"]}, {"required":["byteSize"]}]});
        assert_eq!(kept_in(file), NONE);
        // If every choice is in doubt, the file keeps what it has.
        let schema = json!({"oneOf":[{}, {}, needs("sha256")]});
        assert_eq!(kept(&schema, json!({}), &["file"]), BOTH);
    }

    /// The schema of the digest itself can refuse it in every way that a schema can.
    #[test]
    fn a_plain_value_is_judged_by_its_whole_schema() {
        const SIZE: [&str; 1] = ["byteSize"];
        for (digest, expected) in [
            (json!({"$ref":"#/$defs/no"}), &SIZE[..]),
            (json!({"$ref":"#/$defs/chain"}), &SIZE),
            (json!({"$ref":"#/$defs/cycle"}), &SIZE),
            (json!({"$ref":"#/$defs/missing"}), &SIZE),
            (json!({"allOf":[{}, false]}), &SIZE),
            (json!({"allOf":[{}, {"$ref":"#/$defs/no"}]}), &SIZE),
            (json!({"anyOf":[false, {"type":"null"}]}), &SIZE),
            (json!({"oneOf":[{}, {"type":"string"}]}), &SIZE),
            (json!({"not":{"type":"string"}}), &SIZE),
            (json!({"type":["integer", "null"]}), &SIZE),
            (json!({"const":"1"}), &SIZE),
            (json!({"$ref":"#/$defs/yes"}), &BOTH),
            (json!({"anyOf":[false, {"type":"string"}]}), &BOTH),
            (
                json!({"oneOf":[{"type":"integer"}, {"type":"string"}]}),
                &BOTH,
            ),
            (json!({"type":"string","pattern":"^[0-9a-f]+$"}), &BOTH),
        ] {
            let properties = json!({"properties":{"sha256":digest}});
            for file in [properties.clone(), json!({"allOf":[{}, properties]})] {
                let schema = json!({"properties":{"file":file},"$defs":{
                    "no":false,
                    "yes":true,
                    "chain":{"$ref":"#/$defs/no"},
                    "cycle":{"$ref":"#/$defs/cycle"}}});
                assert_eq!(kept(&schema, json!({}), &["file"]), expected, "{file}");
            }
        }
        // The size is a whole number.
        for (name, expected) in [("integer", &BOTH[..]), ("string", &["sha256"])] {
            let file = json!({"properties":{"byteSize":{"type":name}}});
            assert_eq!(kept_in(file), expected, "{name}");
        }
        // A reference tells the branches of a union apart, too.
        let branch =
            |kind: &str, file: Value| json!({"properties":{"kind":{"$ref":kind},"file":file}});
        let schema = json!({"$defs":{"a":{"const":"a"},"b":{"enum":["b"]}},"oneOf":[
            branch("#/$defs/a", closed(&BOTH)), branch("#/$defs/b", closed(&[]))]});
        assert_eq!(kept(&schema, json!({"kind":"a"}), &["file"]), BOTH);
        assert_eq!(kept(&schema, json!({"kind":"b"}), &["file"]), NONE);
    }

    #[test]
    fn local_references_are_followed() {
        let with = |file: Value| {
            json!({"properties":{"file":file},"$defs":{
                "a/b":closed(&["byteSize"]),
                "strict":closed(&[]),
                "chain":{"$ref":"#/$defs/strict"}}})
        };
        for (file, expected) in [
            (json!({"$ref":"#/$defs/strict"}), &NONE[..]),
            (json!({"$ref":"#/$defs/chain"}), &NONE),
            (json!({"$ref":"#/$defs/a~1b"}), &["byteSize"]),
            (
                json!({"allOf":[{"$ref":"#/$defs/a~1b"}, {}]}),
                &["byteSize"],
            ),
            (
                json!({"anyOf":[{"type":"null"}, {"$ref":"#/$defs/strict"}]}),
                &NONE,
            ),
            // What cannot be looked up might be strict.
            (json!({"$ref":"#/$defs/missing"}), &NONE),
            (json!({"$ref":"https://gearup.kr/file.json"}), &NONE),
        ] {
            let schema = with(file.clone());
            assert_eq!(kept(&schema, json!({}), &["file"]), expected, "{file}");
        }
    }

    #[test]
    fn cyclic_references_end() {
        for defs in [
            json!({"a":{"$ref":"#/$defs/a"}}),
            json!({"a":{"$ref":"#/$defs/b"},"b":{"allOf":[{"$ref":"#/$defs/a"}]}}),
            json!({"a":{"anyOf":[{"$ref":"#/$defs/a"}, {"$ref":"#/$defs/a"}]}}),
        ] {
            let schema = json!({"properties":{"file":{"$ref":"#/$defs/a"}},"$defs":defs});
            assert_eq!(kept(&schema, json!({}), &["file"]), NONE, "{defs}");
        }
        // A cycle beside a branch that does end leaves that branch usable.
        let defs = json!({"a":{"anyOf":[{"$ref":"#/$defs/a"}, closed(&["sha256"])]}});
        let schema = json!({"properties":{"file":{"$ref":"#/$defs/a"}},"$defs":defs});
        assert_eq!(kept(&schema, json!({}), &["file"]), ["sha256"]);
        // A tree that contains itself is fine, since each level has a value of its own.
        let tree = json!({"properties":{"next":{"$ref":"#"},"file":closed(&[])},
            "additionalProperties":false});
        assert_eq!(kept(&tree, json!({}), &["next", "next", "file"]), NONE);
        // No cycle, but twice the work with every step, and a chain that is too deep.
        let mut defs = json!({"d0":closed(&BOTH)});
        let mut chain = json!({"d0":closed(&BOTH)});
        for i in 1..5000 {
            let next = json!({"$ref":format!("#/$defs/d{}", i - 1)});
            chain[format!("d{i}")] = next.clone();
            if i <= 40 {
                defs[format!("d{i}")] = json!({"allOf":[next, next]});
            }
        }
        for (defs, last) in [(defs, 40), (chain, 4999)] {
            let file = json!({"$ref":format!("#/$defs/d{last}")});
            let schema = json!({"properties":{"file":file},"$defs":defs});
            assert_eq!(kept(&schema, json!({}), &["file"]), NONE);
        }
    }

    #[test]
    fn the_first_bytes_decide_on_the_type() {
        for (name, bytes, expected) in [
            ("a.pdf", &b"\x89PNG\r\n\x1a\n"[..], "image/png"),
            ("a", b"\xff\xd8\xff\xe0", "image/jpeg"),
            ("a.bin", b"%PDF-1.7", "application/pdf"),
            ("a.webp", b"RIFF\0\0\0\0WEBP", "image/webp"),
            ("a.HWPX", b"PK\x03\x04", "application/hwp+zip"),
            ("a.zip", b"PK\x03\x04", "application/zip"),
            ("a.csv", b"a,b", "text/csv"),
            ("a.png", b"not a picture", "application/octet-stream"),
            ("a.html", b"<script>", "application/octet-stream"),
            ("a.txt", b"\xff\xfe\0", "application/octet-stream"),
        ] {
            assert_eq!(mime_type(name, bytes), expected, "{name}");
        }
    }
}
