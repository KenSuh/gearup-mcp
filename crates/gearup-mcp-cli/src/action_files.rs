//! 액션 입력에 로컬 파일을 첨부하고, 응답에 담긴 파일을 검증해 저장한다.
use crate::{
    Result, field,
    local_engines::{scoped_output_dir, scoped_path},
    read_file,
    registry_sync::{Caller, execute, input_schema},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

/// The most that one attached file may hold before it is encoded.
const MAX_ATTACHMENT_BYTES: usize = 6 * 1024 * 1024;
const MAX_PATH_DEPTH: usize = 16;

/// Runs an action for the command line. `attachments` are `<dot.path>=<local file>`. With `out`,
/// the file in the answer is saved there and the answer only describes it.
pub(crate) async fn run(
    mut args: Value,
    attachments: &[String],
    out: Option<&str>,
) -> Result<Value> {
    // An unusable destination has to fail before the action runs, as some run only once.
    if let Some(out) = out {
        output_path(out)?;
    }
    if !attachments.is_empty() {
        let schema = input_schema(field(&args, "actionId")?)?;
        for attachment in attachments {
            attach(&mut args["input"], &schema, attachment)?;
        }
    }
    let result = execute("gearup.run_action", args, Caller::Cli).await?;
    match out {
        Some(out) => save(result, out),
        None => Ok(result),
    }
}

/// With GEARUP_FILE_ROOT set, the files of an action are confined to it like those of MCP callers.
fn confined() -> bool {
    env::var_os("GEARUP_FILE_ROOT").is_some()
}

/// Where `out` leads. Only a new name or a regular file is accepted, never a link.
fn output_path(out: &str) -> Result<PathBuf> {
    let path = scoped_output_dir(out, confined())?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        _ => return Err("OUTPUT_PATH_REFUSED".into()),
    }
    if !path.parent().is_some_and(Path::is_dir) {
        return Err("OUTPUT_DIRECTORY_MISSING".into());
    }
    Ok(path)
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

fn save(result: Value, out: &str) -> Result<Value> {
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
    // Something else may be there since the first check.
    let path = output_path(out)?;
    let dir = path.parent().ok_or("OUTPUT_DIRECTORY_MISSING")?;
    // Dropping the temporary file deletes it. The rename replaces a link and does not follow it.
    let mut tmp = NamedTempFile::new_in(dir).map_err(|_| "OUTPUT_CREATE_FAILED")?;
    tmp.write_all(&bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|_| "OUTPUT_WRITE_FAILED")?;
    tmp.persist(&path).map_err(|_| "OUTPUT_REPLACE_FAILED")?;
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
    let slot = slot(input, &target)?;
    let (name, bytes) = read_attachment(file)?;
    let mut value = json!({
        "fileName":name,
        "mimeType":mime_type(&name, &bytes),
        "byteSize":bytes.len(),
        "sha256":format!("{:x}", Sha256::digest(&bytes)),
        "contentBase64":STANDARD.encode(&bytes),
    });
    // Most actions take a file without its size and digest, and refuse keys they do not know.
    if let Some(fields) = value.as_object_mut() {
        for key in ["byteSize", "sha256"] {
            if refuses(schema, &target, key) {
                fields.shift_remove(key);
            }
        }
    }
    *slot = value;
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

/// The schema itself and every alternative in it.
fn alternatives(schema: &Value) -> Vec<&Value> {
    let nested = ["anyOf", "oneOf", "allOf"]
        .into_iter()
        .filter_map(|key| schema[key].as_array())
        .flatten()
        .flat_map(alternatives);
    std::iter::once(schema).chain(nested).collect()
}

/// Whether `schema` describes the object at `path` and allows no `key` in it.
fn refuses(schema: &Value, path: &[&str], key: &str) -> bool {
    let mut at = alternatives(schema);
    for part in path {
        at = at
            .into_iter()
            .filter_map(|schema| match schema["properties"].get(part) {
                None if index(part).is_some() => schema.get("items"),
                found => found,
            })
            .flat_map(alternatives)
            .collect();
    }
    let mut objects = at
        .into_iter()
        .filter(|schema| schema["properties"].is_object())
        .peekable();
    objects.peek().is_some()
        && objects.all(|schema| {
            schema["additionalProperties"] == false && schema["properties"].get(key).is_none()
        })
}

fn read_attachment(file: &str) -> Result<(String, Vec<u8>)> {
    let path = scoped_path(file, confined())?;
    let meta = fs::symlink_metadata(&path).map_err(|_| "INPUT_OPEN_FAILED")?;
    // A link, folder or device. Opening some of these would block.
    if !meta.is_file() {
        return Err("ATTACHMENT_REFUSED".into());
    }
    if meta.len() > MAX_ATTACHMENT_BYTES as u64 {
        return Err("ATTACHMENT_TOO_LARGE".into());
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("INVALID_PATH")?
        .to_owned();
    let bytes = read_file(&path, MAX_ATTACHMENT_BYTES)?;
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

    #[test]
    fn only_a_closed_schema_refuses_a_key() {
        let closed = json!({"properties":{"fileName":{}},"additionalProperties":false});
        let full = json!({"properties":{"sha256":{}},"additionalProperties":false});
        let object = |file: Value| json!({"properties":{"file":file}});
        for (schema, refused) in [
            (object(closed.clone()), true),
            (object(json!({"anyOf":[closed, closed]})), true),
            (object(json!({"anyOf":[closed, full]})), false),
            (object(full), false),
            (object(json!({"properties":{"fileName":{}}})), false),
            (object(json!({"type":"object"})), false),
            (json!({"type":"object"}), false),
        ] {
            assert_eq!(refuses(&schema, &["file"], "sha256"), refused, "{schema}");
        }
        let list = json!({"properties":{"files":{"type":"array","items":closed}}});
        assert!(refuses(&list, &["files", "0"], "sha256"));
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
