use crate::{
    policy::{
        check_font, check_image, resource, safe_path, text, UploadKind, CSS_LIMIT, INDEX, POSTER,
        PUBLIC_HTML_LIMIT, SCRIPT_COUNT_LIMIT,
    },
    zip_scan::Files,
    LandingValidatorError as Error,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use html5gum::{Token, Tokenizer};
use std::collections::BTreeMap;

pub(crate) fn check_json(s: &str, path: &str) -> Result<(), Error> {
    serde_json::from_str::<serde_json::Value>(s)
        .map(|_| ())
        .map_err(|_| Error::new("INVALID_JSON", path))
}

fn local(files: &Files, url: &str, kind: &str) -> bool {
    let path = url.strip_prefix("./").unwrap_or(url);
    files.contains_key(path) && resource(path).is_ok_and(|(mime, _)| mime.starts_with(kind))
}

fn css_reference(files: &Files, path: &str, url: &str, font: bool) -> Result<(), Error> {
    if font {
        if let Some(encoded) = url.strip_prefix("data:font/woff2;base64,") {
            let data = STANDARD
                .decode(encoded)
                .map_err(|_| Error::new("FONT_FORMAT", path))?;
            return check_font(&data, "font/woff2", path);
        }
    }
    let clean = url.strip_prefix("./").unwrap_or(url);
    let relative = if clean.starts_with("assets/") {
        clean.to_owned()
    } else {
        format!(
            "{}{clean}",
            path.rsplit_once('/')
                .map_or("", |(dir, _)| &path[..=dir.len()])
        )
    };
    if local(files, &relative, if font { "font/" } else { "image/" }) {
        Ok(())
    } else {
        Err(Error::new(
            if font {
                "FONT_REFERENCE"
            } else {
                "ASSET_REFERENCE"
            },
            path,
        ))
    }
}

fn ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')
}

fn safe_escapes(bytes: &[u8]) -> bool {
    let mut input = bytes.iter();
    while let Some(&c) = input.next() {
        if c == b'\\' && !input.next().is_some_and(|v| b",.:'%#()[]/".contains(v)) {
            return false;
        }
    }
    true
}

fn valid_layer(name: &str, rest: &str) -> bool {
    let mut params = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '/' if chars.next_if_eq(&'*').is_some() => {
                loop {
                    match chars.next() {
                        None => return false,
                        Some('*') if chars.next_if_eq(&'/').is_some() => break,
                        _ => {}
                    }
                }
                params.push(' ');
            }
            '@' | '"' | '\'' | '`' => return false,
            '{' => return true,
            ';' | '}' => break,
            '(' => {
                for (count, part) in chars.by_ref().enumerate() {
                    if part == ')' && count > 0 {
                        break;
                    }
                    if !part.is_ascii_alphanumeric()
                        && !part.is_whitespace()
                        && !".:/%_-".contains(part)
                    {
                        return false;
                    }
                }
                params.push('(');
            }
            _ => params.push(c),
        }
    }
    let params = params.trim();
    name == "layer" && !params.is_empty() && params.bytes().all(ident)
}

pub fn scan_css(css: &str, path: &str, files: &Files, zip: bool) -> Result<(), Error> {
    let error = |code| Error::new(code, path);
    let syntax = || error("CSS_SYNTAX");
    if css.len() > CSS_LIMIT
        || css.contains('\0')
        || !safe_escapes(css.as_bytes())
        || css.to_ascii_lowercase().contains("</style")
    {
        return Err(syntax());
    }
    let bytes = css.as_bytes();
    let mut stack = Vec::new();
    let mut i = 0;
    let mut font_depth = None;
    let mut font_url = false;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'\\' => i += 2,
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                i += css[i..].find("*/").ok_or_else(syntax)? + 2;
            }
            b'"' | b'\'' => {
                i += 1;
                loop {
                    match bytes.get(i).copied() {
                        None | Some(b'\n' | b'\r' | 12) => return Err(syntax()),
                        Some(b'\\') => i += 2,
                        Some(v) if v == c => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'@' => {
                i += 1;
                let start = i;
                while i < bytes.len() && ident(bytes[i]) {
                    i += 1
                }
                match css[start..i].to_ascii_lowercase().as_str() {
                    "layer" if valid_layer(&css[start..i], &css[i..]) => {}
                    "container" | "supports" | "keyframes" | "media" | "property" => {}
                    "font-face"
                        if zip
                            && font_depth.is_none()
                            && css[i..].trim_start().starts_with('{') =>
                    {
                        font_depth = Some(stack.len() + 1);
                        font_url = false;
                    }
                    _ => return Err(error("CSS_AT_RULE")),
                }
            }
            c if ident(c) => {
                let start = i;
                while i < bytes.len() && ident(bytes[i]) {
                    i += 1
                }
                let mut paren = i;
                while bytes.get(paren).is_some_and(u8::is_ascii_whitespace) {
                    paren += 1;
                }
                if bytes.get(paren) != Some(&b'(') {
                    continue;
                }
                match css[start..i].to_ascii_lowercase().as_str() {
                    "image" | "image-set" | "-webkit-image-set" | "src" | "expression"
                    | "paint" | "local" => return Err(error("CSS_FUNCTION")),
                    "url" => {
                        i = paren + 1;
                        let end = i + css[i..].find(')').ok_or_else(syntax)?;
                        let raw = css[i..end].trim();
                        let url = match raw.as_bytes().first() {
                            Some(b'\'' | b'"')
                                if raw.len() >= 2
                                    && raw.as_bytes().first() == raw.as_bytes().last() =>
                            {
                                &raw[1..raw.len() - 1]
                            }
                            _ => raw,
                        };
                        if url.is_empty() || url.contains(['\'', '"', '(']) {
                            return Err(error("CSS_URL"));
                        }
                        css_reference(files, path, url, font_depth.is_some())?;
                        font_url |= font_depth.is_some();
                        i = end + 1;
                    }
                    _ => {}
                }
            }
            b'{' | b'(' | b'[' => {
                if stack.len() >= 256 {
                    return Err(syntax());
                }
                stack.push(match c {
                    b'{' => b'}',
                    b'(' => b')',
                    _ => b']',
                });
                i += 1;
            }
            b'}' | b')' | b']' => {
                if font_depth == Some(stack.len()) {
                    if !font_url {
                        return Err(error("CSS_AT_RULE"));
                    }
                    font_depth = None;
                }
                if stack.pop() != Some(c) {
                    return Err(syntax());
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    if !stack.is_empty() {
        return Err(syntax());
    }
    Ok(())
}

const TAGS:&str="header footer main nav aside article section div span p h1 h2 h3 h4 h5 h6 strong b em i u s small mark sub sup kbd code pre blockquote q time hr br wbr ul ol li dl dt dd table caption thead tbody tfoot tr th td figure figcaption details summary address a img picture video source canvas button";
const COMMON:&str="id class lang dir title role aria-label aria-hidden aria-labelledby aria-describedby aria-controls aria-current aria-live aria-expanded aria-pressed aria-selected hidden inert draggable spellcheck";
type Attrs<'a> = BTreeMap<&'a str, &'a str>;

fn listed(list: &str, name: &str) -> bool {
    list.split_ascii_whitespace().any(|v| name == v)
}
fn custom(name: &str) -> bool {
    name.split_once('-').is_some_and(|(kind, key)| {
        matches!(kind, "data" | "aria") && !key.is_empty() && key.bytes().all(ident)
    })
}
fn allowed(tag: &str, name: &str, value: &str) -> bool {
    let specific=match tag{
        "a"=>"href","img"=>"src srcset sizes alt width height loading decoding fetchpriority",
        "canvas"=>"width height","button"=>"type disabled",
        "video"=>"src poster muted playsinline loop preload width height controls autoplay disablepictureinpicture disableremoteplayback",
        "source"=>"src srcset sizes type media","th"=>"scope colspan rowspan","td"=>"colspan rowspan",
        "ol"=>"start reversed","details"=>"open","time"=>"datetime",_=>"",
    };
    listed(COMMON, name)
        || listed(specific, name)
        || custom(name)
        || (name == "tabindex" && matches!(value, "0" | "-1"))
        || (tag == "div" && name == "contenteditable" && value == "plaintext-only")
}

fn descriptor(value: &str) -> bool {
    if let Some(w) = value.strip_suffix('w') {
        return (1..=5).contains(&w.len())
            && !w.starts_with('0')
            && w.bytes().all(|c| c.is_ascii_digit());
    }
    let Some(x) = value.strip_suffix('x') else {
        return false;
    };
    let (whole, frac) = x.split_once('.').unwrap_or((x, "0"));
    whole.len() == 1
        && matches!(whole.as_bytes()[0], b'1'..=b'9')
        && (1..=2).contains(&frac.len())
        && frac.bytes().all(|c| c.is_ascii_digit())
}

fn html_error(code: &'static str) -> Error {
    Error::new(code, INDEX)
}
struct Scanner<'a> {
    files: &'a Files,
    zip: bool,
    poster: bool,
    pixels: u64,
    css_bytes: usize,
    scripts: usize,
    linked_bytes: usize,
    embedded_bytes: usize,
}

impl Scanner<'_> {
    fn style(&mut self, css: &str, linked: bool) -> Result<(), Error> {
        self.css_bytes += css.len();
        if self.css_bytes > CSS_LIMIT {
            return Err(html_error("CSS_LIMIT"));
        }
        if linked {
            self.linked_bytes += css.len();
            Ok(())
        } else {
            scan_css(css, INDEX, self.files, self.zip)
        }
    }

    fn image(&mut self, url: &str) -> Result<(), Error> {
        if self.zip {
            return if local(self.files, url, "image/") {
                Ok(())
            } else {
                Err(html_error("ASSET_REFERENCE"))
            };
        }
        let (mime, encoded) = url
            .strip_prefix("data:")
            .and_then(|s| s.split_once(";base64,"))
            .ok_or_else(|| html_error("ASSET_REFERENCE"))?;
        let data = STANDARD
            .decode(encoded)
            .map_err(|_| html_error("IMAGE_ENCODING"))?;
        check_image(&data, mime, INDEX, &mut self.pixels)?;
        self.embedded_bytes += url
            .len()
            .saturating_sub("assets/".len() + 64 + ".webp".len());
        self.poster = true;
        Ok(())
    }

    fn script(&mut self, attrs: &Attrs<'_>, content: &str) -> Result<(), Error> {
        self.scripts += 1;
        let invalid = || html_error("HTML_SCRIPT");
        if !self.zip
            || self.scripts > SCRIPT_COUNT_LIMIT
            || content.to_ascii_lowercase().contains("</script")
        {
            return Err(invalid());
        }
        if attrs.is_empty() {
            return Ok(());
        }
        if attrs.get("type") == Some(&"application/json")
            && attrs.len() == 2
            && attrs
                .get("id")
                .is_some_and(|id| (1..=128).contains(&id.len()) && id.bytes().all(ident))
        {
            return check_json(content, INDEX);
        }
        let src = attrs.get("src").ok_or_else(invalid)?;
        let path = src.strip_prefix("./").unwrap_or(src);
        if !safe_path(path)
            || !path.starts_with("assets/")
            || !path.ends_with(".js")
            || !content.trim().is_empty()
            || attrs.keys().any(|k| !matches!(*k, "src" | "defer"))
        {
            return Err(invalid());
        }
        if !self.files.contains_key(path) {
            return Err(html_error("SCRIPT_REFERENCE"));
        }
        Ok(())
    }

    fn head(&mut self, tag: &str, a: &Attrs<'_>) -> Result<(), Error> {
        let invalid = || html_error("HTML_HEAD_ELEMENT");
        let get = |name: &str| a.get(name).copied().unwrap_or("");
        match tag {
            "meta" if a.len() == 1 && get("charset").eq_ignore_ascii_case("utf-8") => Ok(()),
            "meta" if a.len() == 2 && !get("content").is_empty() => {
                if matches!(
                    get("name"),
                    "viewport" | "theme-color" | "description" | "color-scheme"
                ) {
                    return Ok(());
                }
                if self.zip {
                    if matches!(get("name"), "robots" | "referrer")
                        || matches!(get("property"), "og:title" | "og:description" | "og:type")
                    {
                        return Ok(());
                    }
                    if get("property") == "og:image" {
                        return self.image(get("content"));
                    }
                }
                Err(invalid())
            }
            "link" if a.len() == 2 && get("rel") == "stylesheet" => {
                let url = get("href");
                let path = url.strip_prefix("./").unwrap_or(url);
                let data = self
                    .files
                    .get(path)
                    .filter(|_| path.ends_with(".css"))
                    .ok_or_else(|| html_error("STYLESHEET_REFERENCE"))?;
                self.style(text(data, path)?, true)
            }
            "link"
                if self.zip
                    && (get("rel") == "icon"
                        || (get("rel") == "preload" && get("as") == "image"))
                    && a.keys()
                        .all(|k| listed("rel as href type fetchpriority", k)) =>
            {
                self.image(get("href"))
            }
            _ => Err(invalid()),
        }
    }

    fn element(
        &mut self,
        tag: &str,
        parent: &str,
        a: &Attrs<'_>,
        fallback: bool,
    ) -> Result<(), Error> {
        let attr = || html_error("HTML_ATTRIBUTE");
        match tag {
            "meta" | "link" => return self.head(tag, a),
            "base" => return Err(html_error("HTML_HEAD_ELEMENT")),
            "html" => {
                for (&key, &v) in a {
                    if key == "lang" {
                        if !(1..=32).contains(&v.len())
                            || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        {
                            return Err(attr());
                        }
                    } else if key != "class" && !(key.starts_with("data-") && custom(key)) {
                        return Err(attr());
                    }
                }
                return Ok(());
            }
            "head" if a.is_empty() => return Ok(()),
            "body" if a.keys().all(|key| listed(COMMON, key)) => return Ok(()),
            "noscript" if self.zip && a.is_empty() => return Ok(()),
            _ if !listed(TAGS, tag) => return Err(html_error("HTML_ELEMENT")),
            _ => {}
        }
        if tag == "source" && !matches!(parent, "picture" | "video") {
            return Err(html_error("HTML_SOURCE"));
        }
        if tag == "video"
            && a.contains_key("autoplay")
            && !["src", "poster", "srcset"]
                .iter()
                .any(|key| a.contains_key(key))
        {
            return Err(attr());
        }
        for (&name, &v) in a {
            if !allowed(tag, name, v) {
                return Err(attr());
            }
            match name {
                "href"
                    if !v
                        .strip_prefix('#')
                        .is_some_and(|s| (1..=100).contains(&s.len()) && s.bytes().all(ident)) =>
                {
                    return Err(html_error("HTML_LINK"))
                }
                "src" if tag == "source" && parent != "video" => {
                    return Err(html_error("HTML_SOURCE"))
                }
                "src" if matches!(tag, "video" | "source") && !local(self.files, v, "video/") => {
                    return Err(html_error("ASSET_REFERENCE"))
                }
                "src" if matches!(tag, "video" | "source") => {}
                "src" | "poster" => {
                    self.image(v)?;
                    if fallback {
                        self.poster = true;
                    }
                }
                "srcset" => {
                    if tag == "source" && parent != "picture" {
                        return Err(html_error("HTML_SOURCE"));
                    }
                    for (i, part) in v.split(',').enumerate() {
                        let mut items = part.split_ascii_whitespace();
                        let url = items.next().unwrap_or("");
                        if i >= 16
                            || !safe_path(url)
                            || items.next().is_some_and(|s| !descriptor(s))
                            || items.next().is_some()
                        {
                            return Err(html_error("HTML_SRCSET"));
                        }
                        self.image(url)?;
                    }
                }
                "type" => {
                    let valid = match (tag, parent) {
                        ("button", _) => v == "button",
                        ("source", "picture") => v == "image/webp",
                        _ => matches!(v, "video/mp4" | "video/webm"),
                    };
                    if !valid {
                        return Err(html_error("HTML_SOURCE_TYPE"));
                    }
                }
                _ => {}
            }
        }
        if tag == "img" && !a.contains_key("alt") {
            return Err(html_error("HTML_IMAGE_ALT"));
        }
        Ok(())
    }
}

fn ends_noscript(bytes: &[u8]) -> bool {
    bytes
        .windows(b"</noscript".len())
        .any(|s| s.eq_ignore_ascii_case(b"</noscript"))
}

pub fn scan_html(html: &str, files: &Files, kind: UploadKind) -> Result<(), Error> {
    let zip = kind == UploadKind::Zip;
    let mut scan = Scanner {
        files,
        zip,
        poster: zip && files.contains_key(POSTER),
        css_bytes: 0,
        scripts: 0,
        pixels: 0,
        linked_bytes: 0,
        embedded_bytes: 0,
    };
    let mut tokens = Tokenizer::new(html.strip_prefix('\u{feff}').unwrap_or(html));
    let mut stack = Vec::<String>::new();
    let mut nodes = 0;
    let mut video_sources = None;
    let invalid = || html_error("INVALID_HTML");
    let mut doctype = false;
    while let Some(token) = tokens.next() {
        let token = token.map_err(|_| invalid())?;
        if !doctype {
            match token {
                Token::Doctype(d)
                    if d.name.eq_ignore_ascii_case(b"html")
                        && !d.force_quirks
                        && d.public_identifier.is_none()
                        && d.system_identifier.is_none() =>
                {
                    doctype = true
                }
                Token::Comment(_) => {}
                Token::String(s) if s.value.iter().all(u8::is_ascii_whitespace) => {}
                _ => return Err(invalid()),
            }
            continue;
        }
        if matches!(token, Token::String(_) | Token::StartTag(_)) {
            nodes += 1;
            if nodes > 20_000 || stack.len() > 64 {
                return Err(html_error("HTML_STRUCTURE_LIMIT"));
            }
        }
        match token {
            Token::StartTag(start) => {
                let tag = text(&start.name, INDEX)?;
                let mut attrs = Attrs::new();
                for (k, v) in &start.attributes {
                    attrs.insert(text(k, INDEX)?, text(&v.value, INDEX)?);
                }
                let parent = stack.last().map_or("", String::as_str);
                let fallback = stack.iter().any(|t| t == "noscript");
                if fallback
                    && (!listed("main h1 p img", tag)
                        || attrs.values().any(|v| ends_noscript(v.as_bytes()))
                        || attrs
                            .keys()
                            .any(|k| tag != "img" || !listed("src width height alt", k)))
                {
                    return Err(html_error("HTML_FALLBACK"));
                }
                if parent == "head" && !listed("script style title link meta", tag) {
                    return Err(html_error("HTML_HEAD_ELEMENT"));
                }
                let void = listed("meta link hr br wbr img source", tag);
                if start.self_closing && !void {
                    return Err(invalid());
                }
                if matches!(tag, "script" | "style" | "title") {
                    tokens
                        .set_state(html5gum::naive_next_state(tag.as_bytes()).ok_or_else(invalid)?);
                    let mut content = String::new();
                    loop {
                        match tokens.next().ok_or_else(invalid)?.map_err(|_| invalid())? {
                            Token::String(s) => content.push_str(text(&s.value, INDEX)?),
                            Token::EndTag(end) if end.name == tag.as_bytes() => break,
                            _ => return Err(invalid()),
                        }
                    }
                    match tag {
                        "script" => scan.script(&attrs, &content)?,
                        "style"
                            if attrs.is_empty()
                                || (attrs.len() == 1 && attrs.get("type") == Some(&"text/css")) =>
                        {
                            scan.style(&content, false)?
                        }
                        "title" if attrs.is_empty() => {}
                        _ => return Err(html_error("HTML_ATTRIBUTE")),
                    }
                    continue;
                }
                if tag == "video" {
                    if video_sources.is_some() {
                        return Err(html_error("VIDEO_SOURCE_LIMIT"));
                    }
                    video_sources = Some(if attrs.contains_key("src") { 2 } else { 0 });
                } else if tag == "source" && parent == "video" {
                    let count = video_sources.as_mut().ok_or_else(invalid)?;
                    *count += 1;
                    if *count > 2 {
                        return Err(html_error("VIDEO_SOURCE_LIMIT"));
                    }
                }
                scan.element(tag, parent, &attrs, fallback)?;
                if !void {
                    stack.push(tag.to_owned());
                }
            }
            Token::EndTag(end) => {
                let tag = text(&end.name, INDEX)?;
                if stack.pop().as_deref() != Some(tag) {
                    return Err(invalid());
                }
                if tag == "video" {
                    video_sources = None
                }
            }
            Token::Comment(comment)
                if stack.iter().any(|t| t == "noscript") && ends_noscript(&comment.value) =>
            {
                return Err(html_error("HTML_FALLBACK"));
            }
            Token::Doctype(_) | Token::Error(_) | Token::ProcessingInstruction(_) => {
                return Err(invalid())
            }
            _ => {}
        }
    }
    if !doctype || !stack.is_empty() {
        return Err(invalid());
    }
    if !scan.poster || zip && !files.contains_key(POSTER) && scan.scripts == 0 {
        return Err(html_error("MISSING_POSTER"));
    }
    if html.len().saturating_sub(scan.embedded_bytes) + scan.linked_bytes > PUBLIC_HTML_LIMIT {
        return Err(html_error("HTML_DOCUMENT_LIMIT"));
    }
    Ok(())
}
