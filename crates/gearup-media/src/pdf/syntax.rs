use super::{Budget, Pdf, PdfResult};
use std::{collections::HashMap, rc::Rc};

pub(super) type Id = (usize, usize);
pub(super) type Dict = HashMap<Vec<u8>, Value>;

#[derive(Clone)]
pub(super) enum Value {
    Ref(Id),
    Int(i64),
    Real(f64),
    Name(Rc<[u8]>),
    EmptyArray,
    Array(Rc<Vec<Value>>),
    Dict(Rc<Dict>),
    Null,
    Other,
}

impl Value {
    pub fn number(&self) -> PdfResult<usize> {
        match self {
            Self::Int(n) => usize::try_from(*n).map_err(|_| Pdf),
            _ => Err(Pdf),
        }
    }
    pub fn dict(&self) -> PdfResult<&Dict> {
        match self {
            Self::Dict(d) => Ok(d),
            _ => Err(Pdf),
        }
    }
    pub fn array(&self) -> PdfResult<&[Value]> {
        match self {
            Self::EmptyArray => Ok(&[]),
            Self::Array(a) => Ok(a),
            _ => Err(Pdf),
        }
    }
    pub fn name(&self) -> PdfResult<&[u8]> {
        match self {
            Self::Name(s) => Ok(s),
            _ => Err(Pdf),
        }
    }
    pub fn id(&self) -> PdfResult<Id> {
        match self {
            Self::Ref(id) => Ok(*id),
            _ => Err(Pdf),
        }
    }
}

pub(super) fn get<'a>(dict: &'a Dict, key: &[u8]) -> PdfResult<&'a Value> {
    dict.get(key).ok_or(Pdf)
}

pub(super) fn space(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}
fn delimiter(c: u8) -> bool {
    space(c) || b"()<>[]{}/%".contains(&c)
}

pub(super) struct Parser<'a, 'b> {
    bytes: &'a [u8],
    pos: usize,
    budget: &'b mut Budget,
}

impl Drop for Parser<'_, '_> {
    fn drop(&mut self) {
        self.budget.syntax_bytes -= self.pos;
    }
}

impl<'a, 'b> Parser<'a, 'b> {
    pub fn new(bytes: &'a [u8], budget: &'b mut Budget) -> Self {
        Self {
            bytes: &bytes[..bytes.len().min(budget.syntax_bytes)],
            pos: 0,
            budget,
        }
    }
    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn next(&mut self) -> PdfResult<u8> {
        let c = self.peek().ok_or(Pdf)?;
        self.pos += 1;
        Ok(c)
    }
    fn skip(&mut self) {
        loop {
            while self.peek().is_some_and(space) {
                self.pos += 1;
            }
            if self.peek() != Some(b'%') {
                return;
            }
            while self.peek().is_some_and(|c| !matches!(c, b'\r' | b'\n')) {
                self.pos += 1;
            }
        }
    }
    pub fn done(&mut self) -> bool {
        self.skip();
        self.peek().is_none()
    }
    fn eat(&mut self, word: &[u8]) -> bool {
        self.skip();
        if self
            .rest()
            .strip_prefix(word)
            .is_some_and(|r| r.first().is_none_or(|&c| delimiter(c)))
        {
            self.pos += word.len();
            true
        } else {
            false
        }
    }
    pub fn keyword(&mut self, word: &[u8]) -> PdfResult<bool> {
        let found = self.eat(word);
        if found {
            self.tokens(1)?;
        }
        Ok(found)
    }
    pub fn require(&mut self, word: &[u8]) -> PdfResult<()> {
        self.keyword(word)?.then_some(()).ok_or(Pdf)
    }
    pub fn stream_start(&mut self) -> PdfResult<usize> {
        self.require(b"stream")?;
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
        if self.peek() == Some(b'\r') {
            self.pos += 1;
        }
        if self.next()? != b'\n' {
            return Err(Pdf);
        }
        Ok(self.pos)
    }
    fn word(&mut self) -> PdfResult<&'a [u8]> {
        self.skip();
        let start = self.pos;
        while self.peek().is_some_and(|c| !delimiter(c)) {
            self.pos += 1;
            if self.pos - start > 64 {
                return Err(Pdf);
            }
        }
        if start == self.pos {
            return Err(Pdf);
        }
        Ok(&self.bytes[start..self.pos])
    }
    pub fn uint(&mut self) -> PdfResult<usize> {
        self.tokens(1)?;
        self.unsigned_word()
    }
    fn unsigned_word(&mut self) -> PdfResult<usize> {
        let w = self.word()?;
        std::str::from_utf8(w)
            .map_err(|_| Pdf)?
            .parse()
            .map_err(|_| Pdf)
    }
    pub fn header(&mut self) -> PdfResult<Id> {
        let id = (self.uint()?, self.uint()?);
        self.require(b"obj")?;
        Ok(id)
    }
    pub fn charge_rows(&mut self, n: usize) -> PdfResult<()> {
        self.budget.charge_rows(n)
    }
    fn tokens(&mut self, n: usize) -> PdfResult<()> {
        self.budget.tokens = self.budget.tokens.checked_sub(n).ok_or(Pdf)?;
        Ok(())
    }
    fn name(&mut self) -> PdfResult<Vec<u8>> {
        if self.next()? != b'/' {
            return Err(Pdf);
        }
        let mut result = Vec::new();
        while self.peek().is_some_and(|c| !delimiter(c)) {
            let mut c = self.next()?;
            if c == b'#' {
                let mut hex = || (self.next()? as char).to_digit(16).ok_or(Pdf);
                c = (hex()? * 16 + hex()?) as u8;
            }
            if result.len() >= 1024 || c == 0 {
                return Err(Pdf);
            }
            result.push(c);
        }
        Ok(result)
    }
    fn string(&mut self, depth: usize) -> PdfResult<Value> {
        let mut level = 1;
        while level > 0 {
            match self.next()? {
                b'\\' => {
                    self.next()?;
                }
                b'(' => {
                    level += 1;
                    if depth + level > MAX_NESTING {
                        return Err(Pdf);
                    }
                }
                b')' => level -= 1,
                _ => {}
            }
        }
        Ok(Value::Other)
    }
    fn scalar(&mut self) -> PdfResult<Value> {
        let word = self.word()?;
        match word {
            b"null" => return Ok(Value::Null),
            b"true" | b"false" => return Ok(Value::Other),
            _ => {}
        }
        let s = std::str::from_utf8(word).map_err(|_| Pdf)?;
        if word.contains(&b'.') {
            if !word
                .iter()
                .all(|c| c.is_ascii_digit() || b"+-.".contains(c))
            {
                return Err(Pdf);
            }
            return s.parse::<f64>().map(Value::Real).map_err(|_| Pdf);
        }
        let n = s.parse::<i64>().map_err(|_| Pdf)?;
        let saved = self.pos;
        self.skip();
        if n > 0 && self.peek().is_some_and(|c| c.is_ascii_digit()) {
            if let Ok(generation) = self.unsigned_word() {
                if self.eat(b"R") {
                    self.tokens(2)?;
                    return Ok(Value::Ref((
                        usize::try_from(n).map_err(|_| Pdf)?,
                        generation,
                    )));
                }
            }
        }
        self.pos = saved;
        Ok(Value::Int(n))
    }
    pub fn value(&mut self, depth: usize) -> PdfResult<Value> {
        self.parse(depth, false)
    }
    pub fn trailer(&mut self) -> PdfResult<Value> {
        self.parse(0, true)
    }
    fn parse(&mut self, depth: usize, trailer: bool) -> PdfResult<Value> {
        self.tokens(1)?;
        self.skip();
        let c = self.peek().ok_or(Pdf)?;
        if c == b'[' || self.rest().starts_with(b"<<") {
            if depth >= MAX_NESTING {
                return Err(Pdf);
            }
            self.budget.containers = self.budget.containers.checked_sub(1).ok_or(Pdf)?;
        }
        match c {
            b'/' => Ok(Value::Name(self.name()?.into())),
            b'(' => {
                self.pos += 1;
                self.string(depth)
            }
            b'[' => {
                self.pos += 1;
                let mut array = Vec::new();
                loop {
                    self.skip();
                    if self.peek() == Some(b']') {
                        self.tokens(1)?;
                        self.pos += 1;
                        return Ok(if array.is_empty() {
                            Value::EmptyArray
                        } else {
                            Value::Array(Rc::new(array))
                        });
                    }
                    array.push(self.value(depth + 1)?);
                }
            }
            b'<' if self.rest().starts_with(b"<<") => {
                self.pos += 2;
                let mut dict = Dict::new();
                loop {
                    self.skip();
                    if self.rest().starts_with(b">>") {
                        self.tokens(1)?;
                        self.pos += 2;
                        return Ok(Value::Dict(Rc::new(dict)));
                    }
                    self.tokens(1)?;
                    let key = self.name()?;
                    if trailer && key == b"Encrypt" {
                        return Err(Pdf);
                    }
                    dict.insert(key, self.value(depth + 1)?);
                }
            }
            b'<' => {
                self.pos += 1;
                loop {
                    let c = self.next()?;
                    if c == b'>' {
                        return Ok(Value::Other);
                    }
                    if !space(c) && !c.is_ascii_hexdigit() {
                        return Err(Pdf);
                    }
                }
            }
            _ => self.scalar(),
        }
    }
}

const MAX_NESTING: usize = 32;
