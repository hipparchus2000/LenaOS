// LENAOS-LINK: e29019ec-ea7f-5564-a627-584fc6c6707c component=http-client area=http-client
//! HTTP/HTTPS Client
//!
//! HTTP/1.1 client implementation for LenaOS (Version::Http2 is parse-only).
//!
//! Stage 73: `Content-Encoding: gzip` / `deflate` response
//! bodies are decoded transparently in `Response::parse`
//! (reusing the browser image module's inflate), and requests
//! advertise `Accept-Encoding: gzip, deflate, br`. Stage 74
//! added the Brotli decoder (`brotli.rs`, full RFC 7932
//! including the static dictionary). Plain
//! (identity) responses are untouched; a corrupt compressed
//! body is `HttpError::DecompressionFailed`, except on a
//! redirect response, whose body is discarded so the redirect
//! (and its cookies) still work.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::collections::BTreeMap;
use lazy_static::lazy_static;

use crate::net::{Ipv4Address, Port, socket};
use crate::net::socket::{SocketDomain, SocketType, SocketProtocol};
use crate::tls::TlsStream;
use crate::println;

pub mod brotli;
mod brotli_dict;
pub mod cookies;
pub mod websocket;

/// HTTP methods
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
    Head,
    Options,
    Patch,
    /// WebDAV/CalDAV (Bundle 1 sync).
    Report,
    Propfind,
}

impl Method {
    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
            Method::Head => "HEAD",
            Method::Options => "OPTIONS",
            Method::Patch => "PATCH",
            Method::Report => "REPORT",
            Method::Propfind => "PROPFIND",
        }
    }
}

/// HTTP version
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
    Http2,
}

impl Version {
    pub fn as_str(&self) -> &'static str {
        match self {
            Version::Http10 => "HTTP/1.0",
            Version::Http11 => "HTTP/1.1",
            Version::Http2 => "HTTP/2",
        }
    }
}

/// HTTP request
#[derive(Debug, Clone)]
pub struct Request {
    pub method: Method,
    pub url: Url,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub version: Version,
    /// Stage 74 (SameSite): URL of the page that initiated
    /// this request, or None for a typed / history top-level
    /// navigation. Subresource, fetch/XHR, <img> and <script>
    /// callers must set this (and clear `top_level`) or their
    /// requests look first-party and Strict/Lax cookies leak
    /// cross-site.
    pub initiator: Option<String>,
    /// Stage 74: top-level navigation (vs subresource/fetch).
    pub top_level: bool,
    /// Stage 76: revocation (CRL/OCSP) fetches must neither send
    /// nor store cookies — they are not browsing, and a responder
    /// has no business tracking the client.
    pub no_cookies: bool,
    /// App principal for the network broker (permissions).
    /// None = native system service (sync, revocation, OTA),
    /// which is not an HTML app and keeps its own policy.
    pub principal: Option<crate::platform::permissions::Principal>,
    /// True only for a user-initiated top-level navigation.
    pub user_navigation: bool,
}

impl Request {
    /// Create new GET request
    pub fn get(url: &str) -> Result<Self, HttpError> {
        Ok(Self {
            method: Method::Get,
            url: Url::parse(url)?,
            headers: BTreeMap::new(),
            body: Vec::new(),
            version: Version::Http11,
            initiator: None,
            top_level: true,
            no_cookies: false,
            principal: None,
            user_navigation: false,
        })
    }

    /// Create new POST request
    pub fn post(url: &str, body: Vec<u8>) -> Result<Self, HttpError> {
        let mut req = Self {
            method: Method::Post,
            url: Url::parse(url)?,
            headers: BTreeMap::new(),
            body,
            version: Version::Http11,
            initiator: None,
            top_level: true,
            no_cookies: false,
            principal: None,
            user_navigation: false,
        };
        req.header("Content-Type", "application/x-www-form-urlencoded");
        Ok(req)
    }

    /// Add header. Client-owned headers (Host, Content-Length,
    /// Connection, Transfer-Encoding) and Cookie (owned by the
    /// cookie jar, recomputed per redirect hop) are refused, as
    /// are names/values that could inject extra header lines.
    pub fn header(&mut self, name: &str, value: &str) -> &mut Self {
        if valid_header_name(name)
            && valid_header_value(value)
            && !client_owned_header(name)
            && !name.eq_ignore_ascii_case("cookie")
        {
            self.headers.insert(name.to_string(), value.to_string());
        }
        self
    }

    /// Build request line and headers. Caller headers that are
    /// invalid or client-owned are skipped even if inserted
    /// directly into the map; defaults are suppressed when the
    /// caller supplies its own User-Agent/Accept/Accept-Language/
    /// Accept-Encoding, so no header is ever duplicated.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        let caller = |want: &str| {
            self.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case(want)
                    && valid_header_name(k)
                    && valid_header_value(v)
            })
        };

        // Request line. This client speaks HTTP/1.1 on the wire;
        // Version::Http2 is parse-only and must not be emitted.
        result.extend_from_slice(self.method.as_str().as_bytes());
        result.push(b' ');
        if self.url.path.is_empty() {
            result.push(b'/');
        } else {
            result.extend_from_slice(self.url.path.as_bytes());
        }
        if !self.url.query.is_empty() {
            result.push(b'?');
            result.extend_from_slice(self.url.query.as_bytes());
        }
        result.push(b' ');
        result.extend_from_slice(match self.version {
            Version::Http10 => b"HTTP/1.0".as_slice(),
            _ => b"HTTP/1.1".as_slice(),
        });
        result.extend_from_slice(b"\r\n");

        // Host header (required for HTTP/1.1); the port is
        // omitted only when it is this scheme's default.
        result.extend_from_slice(b"Host: ");
        if self.url.host.contains(':') {
            result.push(b'[');
            result.extend_from_slice(self.url.host.as_bytes());
            result.push(b']');
        } else {
            result.extend_from_slice(self.url.host.as_bytes());
        }
        if self.url.port != default_port(&self.url.scheme) {
            result.push(b':');
            result.extend_from_slice(self.url.port.to_string().as_bytes());
        }
        result.extend_from_slice(b"\r\n");

        result.extend_from_slice(b"Connection: close\r\n");
        if !caller("user-agent") {
            result.extend_from_slice(b"User-Agent: LenaOS/1.0\r\n");
        }
        if !caller("accept") {
            result.extend_from_slice(b"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n");
        }
        if !caller("accept-language") {
            result.extend_from_slice(b"Accept-Language: en-US,en;q=0.5\r\n");
        }
        // Stage 73/74: gzip/deflate/br bodies are decoded in
        // Response::parse. A caller-supplied Accept-Encoding
        // header (below) replaces this default.
        if !caller("accept-encoding") {
            result.extend_from_slice(b"Accept-Encoding: gzip, deflate, br\r\n");
        }

        // Content-Length: always when a body is present, and
        // explicitly zero for body-bearing methods with an
        // empty body (a POST with no length is ambiguous).
        if !self.body.is_empty()
            || matches!(
                self.method,
                Method::Post | Method::Put | Method::Patch
                    | Method::Report | Method::Propfind
            )
        {
            result.extend_from_slice(b"Content-Length: ");
            result.extend_from_slice(self.body.len().to_string().as_bytes());
            result.extend_from_slice(b"\r\n");
        }

        for (name, value) in &self.headers {
            if !valid_header_name(name)
                || !valid_header_value(value)
                || client_owned_header(name)
            {
                continue;
            }
            result.extend_from_slice(name.as_bytes());
            result.extend_from_slice(b": ");
            result.extend_from_slice(value.as_bytes());
            result.extend_from_slice(b"\r\n");
        }

        result.extend_from_slice(b"\r\n");
        result.extend_from_slice(&self.body);
        result
    }
}

/// HTTP response
#[derive(Debug, Clone)]
pub struct Response {
    pub version: Version,
    pub status: u16,
    pub status_text: String,
    pub headers: BTreeMap<String, String>,
    /// Stage 72: every Set-Cookie header, in order. The headers
    /// map above collapses duplicates (last wins), which would
    /// lose all but one cookie per response.
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
}

impl Response {
    /// Parse response from bytes. The returned length is the
    /// wire bytes consumed (headers + framed body), so a
    /// caller can find a following message in the buffer.
    pub fn parse(data: &[u8]) -> Result<(Self, usize), HttpError> {
        Self::parse_inner(data, false)
    }

    /// Parse, knowing whether the request was HEAD (whose
    /// response carries no body whatever Content-Length says).
    /// Interim 1xx responses (100 Continue etc., except 101)
    /// are skipped; a truncated body is an error, never a
    /// silently empty one.
    fn parse_inner(data: &[u8], head: bool) -> Result<(Self, usize), HttpError> {
        let mut offset = 0usize;
        let mut interim = 0u32;
        loop {
            let slice = &data[offset..];
            // Header terminator: CRLF or bare-LF form, first wins.
            let crlf = slice
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| (p, 4usize));
            let lf = slice
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, 2usize));
            let (header_end, term_len) = match (crlf, lf) {
                (Some(a), Some(b)) => {
                    if a.0 <= b.0 { a } else { b }
                }
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => return Err(HttpError::InvalidResponse),
            };
            if header_end > MAX_HEADER_BYTES {
                return Err(HttpError::InvalidResponse);
            }
            let body_start = offset + header_end + term_len;
            let header_data = &data[offset..offset + header_end];

            // Status line; a response with no headers at all
            // has no newline inside header_data.
            let status_line_end = header_data
                .iter()
                .position(|&b| b == b'\n')
                .unwrap_or(header_data.len());
            let status_line = core::str::from_utf8(&header_data[..status_line_end])
                .map_err(|_| HttpError::InvalidResponse)?
                .trim_end_matches('\r');
            let parts: Vec<&str> = status_line.split_whitespace().collect();
            if parts.len() < 2 {
                return Err(HttpError::InvalidResponse);
            }
            let version = match parts[0] {
                "HTTP/1.0" => Version::Http10,
                "HTTP/1.1" => Version::Http11,
                "HTTP/2" => Version::Http2,
                _ => return Err(HttpError::InvalidResponse),
            };
            // Status is exactly three digits, 100..=599; the
            // reason phrase is optional (RFC 9112).
            let code = parts[1];
            if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::InvalidResponse);
            }
            let status: u16 = code.parse().map_err(|_| HttpError::InvalidResponse)?;
            if !(100..=599).contains(&status) {
                return Err(HttpError::InvalidResponse);
            }
            let status_text = if parts.len() > 2 {
                parts[2..].join(" ")
            } else {
                String::new()
            };

            if (100..200).contains(&status) && status != 101 {
                interim += 1;
                if interim > 8 || body_start >= data.len() {
                    return Err(HttpError::InvalidResponse);
                }
                offset = body_start;
                continue;
            }

            // Headers: a line without a colon, an invalid name
            // (including space before the colon) or a control
            // character in the value is malformed, not skipped.
            let mut headers: BTreeMap<String, String> = BTreeMap::new();
            let mut set_cookies: Vec<String> = Vec::new();
            let header_lines = if status_line_end < header_data.len() {
                core::str::from_utf8(&header_data[status_line_end + 1..])
                    .map_err(|_| HttpError::InvalidResponse)?
            } else {
                ""
            };
            let mut header_count = 0usize;
            for line in header_lines.lines() {
                if line.is_empty() {
                    continue;
                }
                header_count += 1;
                if header_count > MAX_HEADERS {
                    return Err(HttpError::InvalidResponse);
                }
                let pos = line.find(':').ok_or(HttpError::InvalidResponse)?;
                let raw_name = &line[..pos];
                if !valid_header_name(raw_name) {
                    return Err(HttpError::InvalidResponse);
                }
                let name = raw_name.to_lowercase();
                let value = line[pos + 1..].trim().to_string();
                if !valid_header_value(&value) {
                    return Err(HttpError::InvalidResponse);
                }
                if name == "set-cookie" {
                    set_cookies.push(value.clone());
                }
                if name == "content-length" {
                    // Duplicates (or a comma list) must all
                    // agree; differing lengths are a smuggling
                    // shape and are rejected outright.
                    let n = parse_content_length(&value)?;
                    let norm = n.to_string();
                    if let Some(existing) = headers.get(&name) {
                        if *existing != norm {
                            return Err(HttpError::InvalidResponse);
                        }
                        continue;
                    }
                    headers.insert(name, norm);
                    continue;
                }
                if name == "content-encoding" {
                    // Repeated Content-Encoding headers are
                    // equivalent to one comma-joined header
                    // (RFC 9110 section 8.4).
                    if let Some(existing) = headers.get_mut(&name) {
                        existing.push_str(", ");
                        existing.push_str(&value);
                        continue;
                    }
                }
                headers.insert(name, value);
            }

            // Body framing (RFC 9112 section 6.3). HEAD, 204
            // and 304 carry no body; chunked must be the final
            // transfer coding; any other Transfer-Encoding
            // makes the body close-delimited and Content-Length
            // is ignored (and removed, so nothing downstream
            // frames by it).
            let te = headers.get("transfer-encoding").cloned();
            let chunked = te
                .as_deref()
                .map(|v| {
                    v.rsplit(',')
                        .next()
                        .map(|t| t.trim().eq_ignore_ascii_case("chunked"))
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if te.is_some() {
                headers.remove("content-length");
            }
            let no_body = head || status == 204 || status == 304;
            let (wire_body, consumed) = if no_body {
                (Vec::new(), body_start)
            } else if chunked {
                let (body, wire) = Self::decode_chunked(&data[body_start..])?;
                (body, body_start + wire)
            } else if te.is_some() {
                let body = data[body_start..].to_vec();
                if body.len() > MAX_RESPONSE_BYTES {
                    return Err(HttpError::InvalidResponse);
                }
                let consumed = data.len();
                (body, consumed)
            } else if let Some(len_str) = headers.get("content-length") {
                let content_len: u64 =
                    len_str.parse().map_err(|_| HttpError::InvalidResponse)?;
                if content_len > MAX_RESPONSE_BYTES as u64 {
                    return Err(HttpError::InvalidResponse);
                }
                let content_len = content_len as usize;
                if data.len() - body_start < content_len {
                    // Truncated body: an error, not empty.
                    return Err(HttpError::InvalidResponse);
                }
                (
                    data[body_start..body_start + content_len].to_vec(),
                    body_start + content_len,
                )
            } else {
                let body = data[body_start..].to_vec();
                if body.len() > MAX_RESPONSE_BYTES {
                    return Err(HttpError::InvalidResponse);
                }
                let consumed = data.len();
                (body, consumed)
            };

            // Stage 73: decode Content-Encoding transparently.
            // A redirect's body is never rendered, so an
            // undecodable one is discarded rather than failing
            // the redirect (its Set-Cookie headers survive).
            let body = match decode_content_encoding(&headers, wire_body) {
                Ok(decoded) => decoded,
                Err(e) if is_redirect(status) => {
                    println!(
                        "[http] discarding undecodable {} redirect body ({:?})",
                        status, e
                    );
                    Vec::new()
                }
                Err(e) => return Err(e),
            };

            return Ok((
                Self {
                    version,
                    status,
                    status_text,
                    headers,
                    set_cookies,
                    body,
                },
                consumed,
            ));
        }
    }

    /// Decode chunked transfer encoding, returning the body
    /// and the wire bytes consumed (chunk headers, trailers
    /// and all). The terminal zero chunk is required; a
    /// stream that simply stops is truncated, not complete.
    fn decode_chunked(data: &[u8]) -> Result<(Vec<u8>, usize), HttpError> {
        let mut result = Vec::new();
        let mut pos = 0usize;
        loop {
            let line_end = data[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .ok_or(HttpError::InvalidResponse)?;
            let size_line = core::str::from_utf8(&data[pos..pos + line_end])
                .map_err(|_| HttpError::InvalidResponse)?
                .trim();
            let size_str = size_line.split(';').next().unwrap_or("").trim();
            if size_str.is_empty()
                || size_str.len() > 16
                || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(HttpError::InvalidResponse);
            }
            let chunk_size = usize::from_str_radix(size_str, 16)
                .map_err(|_| HttpError::InvalidResponse)?;
            pos += line_end + 1;

            if chunk_size == 0 {
                // Trailer section: header-shaped lines up to a
                // blank line; EOF right after the terminal
                // chunk line is also complete.
                let mut trailer_bytes = 0usize;
                loop {
                    if pos >= data.len() {
                        break;
                    }
                    let end = data[pos..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .ok_or(HttpError::InvalidResponse)?;
                    let line = core::str::from_utf8(&data[pos..pos + end])
                        .map_err(|_| HttpError::InvalidResponse)?
                        .trim_end_matches('\r');
                    pos += end + 1;
                    trailer_bytes += end + 1;
                    if trailer_bytes > MAX_HEADER_BYTES {
                        return Err(HttpError::InvalidResponse);
                    }
                    if line.is_empty() {
                        break;
                    }
                    let colon = line.find(':').ok_or(HttpError::InvalidResponse)?;
                    if !valid_header_name(&line[..colon])
                        || !valid_header_value(line[colon + 1..].trim())
                    {
                        return Err(HttpError::InvalidResponse);
                    }
                }
                break;
            }

            if chunk_size > MAX_RESPONSE_BYTES - result.len() {
                return Err(HttpError::InvalidResponse);
            }
            if chunk_size > data.len() - pos {
                return Err(HttpError::InvalidResponse);
            }
            result.extend_from_slice(&data[pos..pos + chunk_size]);
            pos += chunk_size;
            if data[pos..].starts_with(b"\r\n") {
                pos += 2;
            } else if data[pos..].starts_with(b"\n") {
                pos += 1;
            } else {
                return Err(HttpError::InvalidResponse);
            }
        }
        Ok((result, pos))
    }
}

/// URL parser
#[derive(Debug, Clone)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
}

impl Url {
    /// Parse URL string. Only http/https are accepted (any
    /// other scheme used to fall through to plaintext HTTP
    /// when it carried an explicit port); the scheme and host
    /// are normalised to lower case, a fragment is stripped
    /// (never sent to a server), userinfo is rejected, and
    /// empty hosts, port 0 and control/space characters are
    /// invalid. IPv6 literals parse (host stored bare) but
    /// connecting to one still needs an IPv6 stack this
    /// client does not have yet, so it fails at resolve.
    pub fn parse(url: &str) -> Result<Self, HttpError> {
        if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(HttpError::InvalidUrl);
        }
        let scheme_end = url.find("://").ok_or(HttpError::InvalidUrl)?;
        let scheme_raw = &url[..scheme_end];
        let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
            "https"
        } else if scheme_raw.eq_ignore_ascii_case("http") {
            "http"
        } else {
            return Err(HttpError::InvalidUrl);
        }
        .to_string();

        let rest = &url[scheme_end + 3..];
        let rest = rest.split('#').next().unwrap_or("");
        let auth_end = rest
            .find(|c| c == '/' || c == '?')
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let tail = &rest[auth_end..];
        if authority.contains('@') {
            return Err(HttpError::InvalidUrl);
        }

        let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let close = after_bracket.find(']').ok_or(HttpError::InvalidUrl)?;
            let host = after_bracket[..close].to_lowercase();
            let after = &after_bracket[close + 1..];
            let port = if after.is_empty() {
                default_port(&scheme)
            } else if let Some(p) = after.strip_prefix(':') {
                parse_port(p)?
            } else {
                return Err(HttpError::InvalidUrl);
            };
            (host, port)
        } else if let Some(pos) = authority.find(':') {
            (
                authority[..pos].to_lowercase(),
                parse_port(&authority[pos + 1..])?,
            )
        } else {
            (authority.to_lowercase(), default_port(&scheme))
        };
        if !valid_host(&host) {
            return Err(HttpError::InvalidUrl);
        }

        let (path, query) = if tail.is_empty() {
            ("/".to_string(), String::new())
        } else if let Some(q) = tail.strip_prefix('?') {
            ("/".to_string(), q.to_string())
        } else {
            split_path_query(tail)
        };

        Ok(Self {
            scheme,
            host,
            port,
            path,
            query,
        })
    }

    /// Check if HTTPS
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// Re-validate a URL that may have been built by hand
    /// through the public fields, before it reaches the wire.
    pub fn validate(&self) -> bool {
        (self.scheme == "http" || self.scheme == "https")
            && self.port != 0
            && valid_host(&self.host)
            && self.path.starts_with('/')
            && !self
                .path
                .bytes()
                .chain(self.query.bytes())
                .any(|b| b <= 0x20 || b == 0x7f)
    }

    /// Resolve a `Location` header value against this URL (RFC 3986
    /// §5.2, relative resolution). TK-08: the client used to feed the
    /// raw Location straight back into `Url::parse`, so any relative
    /// redirect (`Location: /test.html`) failed with `InvalidUrl`
    /// even though the client claims to follow redirects.
    /// Handles: absolute URLs, scheme-relative (`//host/path`),
    /// absolute paths (`/test.html`), relative paths
    /// (`other.html`, `sub/page.html`, `../up.html`), and
    /// query-only (`?x=1`). A fragment (`#...`) is stripped: it is
    /// never sent to the server.
    pub fn resolve(&self, location: &str) -> Result<Self, HttpError> {
        let location = location.trim();
        let location = location.split('#').next().unwrap_or("");
        if location.is_empty() {
            return Err(HttpError::InvalidUrl);
        }
        // Absolute URL.
        if location.contains("://") {
            return Self::parse(location);
        }
        // Scheme-relative: //host/path keeps this URL's scheme.
        if let Some(rest) = location.strip_prefix("//") {
            return Self::parse(&alloc::format!("{}://{}", self.scheme, rest));
        }
        let mut out = self.clone();
        if let Some(rest) = location.strip_prefix('/') {
            // Absolute path: same scheme/host/port, new path+query.
            // Normalise here too: a Location like /sub/../test.html
            // must resolve to /test.html, not be sent verbatim.
            let (path, query) = split_path_query(&alloc::format!("/{}", rest));
            out.path = normalize_dot_segments(&path);
            out.query = query;
            return Ok(out);
        }
        if let Some(query) = location.strip_prefix('?') {
            // Query-only: same path, new query.
            out.query = query.to_string();
            return Ok(out);
        }
        // Relative path: merge with this URL's directory, then
        // normalise "." / ".." segments (RFC 3986 §5.2.4).
        let base_dir = match self.path.rfind('/') {
            Some(i) => &self.path[..i + 1],
            None => "/",
        };
        let merged = alloc::format!("{}{}", base_dir, location);
        let (path, query) = split_path_query(&merged);
        out.path = normalize_dot_segments(&path);
        out.query = query;
        Ok(out)
    }
}

impl core::fmt::Display for Url {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}://", self.scheme)?;
        if self.host.contains(':') {
            write!(f, "[{}]", self.host)?;
        } else {
            write!(f, "{}", self.host)?;
        }
        if self.port != default_port(&self.scheme) {
            write!(f, ":{}", self.port)?;
        }
        write!(f, "{}", self.path)?;
        if !self.query.is_empty() {
            write!(f, "?{}", self.query)?;
        }
        Ok(())
    }
}

/// Split "path?query" into (path, query); no '?' means an empty query.
fn split_path_query(pq: &str) -> (String, String) {
    match pq.find('?') {
        Some(i) => (pq[..i].to_string(), pq[i + 1..].to_string()),
        None => (pq.to_string(), String::new()),
    }
}

/// RFC 3986 §5.2.4 remove_dot_segments, for absolute paths.
fn normalize_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut result = String::from("/");
    result.push_str(&out.join("/"));
    // A trailing "/.", "/.." or "/" means the resolved path is a
    // directory, so it keeps its trailing slash.
    if (path.ends_with('/') || path.ends_with("/.") || path.ends_with("/.."))
        && !result.ends_with('/')
    {
        result.push('/');
    }
    result
}

/// HTTP client
pub struct Client {
    follow_redirects: bool,
    max_redirects: u32,
}

impl Client {
    /// Create new HTTP client
    pub fn new() -> Self {
        Self {
            follow_redirects: true,
            max_redirects: 10,
        }
    }

    pub fn set_follow_redirects(&mut self, follow: bool) {
        self.follow_redirects = follow;
    }

    pub fn follow_redirects(&self) -> bool {
        self.follow_redirects
    }

    /// Redirect budget, clamped to a hard cap so the hop
    /// counter can never approach overflow.
    pub fn set_max_redirects(&mut self, max: u32) {
        self.max_redirects = max.min(MAX_REDIRECTS_CAP);
    }

    pub fn max_redirects(&self) -> u32 {
        self.max_redirects
    }

    /// Send HTTP request
    pub fn request(&self, req: &Request) -> Result<Response, HttpError> {
        self.request_depth(req, 0)
    }

    /// Send HTTP request, counting redirect/fallback hops. Without the
    /// depth bound, `http://example.com` (301 to https) + the HTTPS
    /// fallback to plain HTTP in `request_https` recursed forever and
    /// would overflow the stack.
    fn request_depth(&self, req: &Request, depth: u32) -> Result<Response, HttpError> {
        if depth > self.max_redirects.min(MAX_REDIRECTS_CAP) {
            return Err(HttpError::TooManyRedirects);
        }
        if !req.url.validate() {
            return Err(HttpError::InvalidUrl);
        }
        // Stage 72 (cookies): the jar owns the Cookie header.
        // Strip any Cookie header carried over from the previous
        // redirect hop (or set by JS fetch, where it is a
        // forbidden header) and recompute it for this hop's URL,
        // so cookies set on a 302 are sent on the follow-up and
        // never leak to a different host/path/scheme.
        // Network broker: every hop, including redirects, is
        // re-checked against the app principal.
        if let Some(principal) = &req.principal {
            let url = alloc::format!("{}", req.url);
            if let Err(e) = crate::platform::permissions::check_network(
                principal,
                &url,
                req.user_navigation,
            ) {
                println!("[http] blocked by app permissions: {}", e);
                return Err(HttpError::ConnectionFailed);
            }
            if crate::platform::permissions::record_network(principal, &req.url.host, 0).is_err() {
                println!("[http] network rate/quota exceeded for {}", principal.app_id);
                return Err(HttpError::ConnectionFailed);
            }
        }
        let mut effective = req.clone();
        effective
            .headers
            .retain(|k, _| !k.eq_ignore_ascii_case("cookie"));
        let partition = effective
            .principal
            .as_ref()
            .map(|p| p.storage_partition())
            .unwrap_or_else(|| String::from("browser"));
        let ctx = cookies::RequestContext {
            initiator: effective.initiator.as_deref(),
            top_level: effective.top_level,
            method_safe: matches!(effective.method, Method::Get | Method::Head),
            partition: &partition,
        };
        if !effective.no_cookies {
            if let Some(cookie) = cookies::header_for(&effective.url, &ctx) {
                effective.headers.insert(String::from("Cookie"), cookie);
            }
        }
        if effective.url.is_https() {
            self.request_https(&effective, depth)
        } else {
            self.request_http(&effective, depth)
        }
    }

    /// Send HTTP request (plaintext)
    fn request_http(&self, req: &Request, depth: u32) -> Result<Response, HttpError> {
        let ip = resolve_host(&req.url.host)?;
        check_principal_resolved(req, ip)?;

        let fd = socket::socket(SocketDomain::Inet, SocketType::Stream, SocketProtocol::Tcp)
            .map_err(|_| HttpError::ConnectionFailed)?;
        let result = self.request_http_on(fd, req, depth, ip);
        let _ = socket::close(fd);
        result
    }

    fn request_http_on(
        &self,
        fd: usize,
        req: &Request,
        depth: u32,
        ip: Ipv4Address,
    ) -> Result<Response, HttpError> {
        socket::connect(fd, ip, Port::new(req.url.port))
            .map_err(|_| HttpError::ConnectionFailed)?;
        send_all(fd, &req.to_bytes())?;

        // Receive until close. A recv error is an error (the
        // partial response is not parsed as if complete), and
        // the wire size is capped so a hostile or broken
        // server cannot grow the buffer without bound.
        let mut response_data = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match socket::recv(fd, &mut buffer, 0) {
                Ok(0) => break,
                Ok(n) => {
                    if n > buffer.len()
                        || response_data.len() + n > MAX_RESPONSE_BYTES
                    {
                        return Err(HttpError::InvalidResponse);
                    }
                    response_data.extend_from_slice(&buffer[..n]);
                }
                Err(_) => return Err(HttpError::ConnectionFailed),
            }
        }

        let (response, _) =
            Response::parse_inner(&response_data, req.method == Method::Head)?;
        self.after_response(req, &response);
        if self.follow_redirects {
            if let Some(next) = redirect_request(req, &response)? {
                return self.request_depth(&next, depth + 1);
            }
        }
        Ok(response)
    }

    /// Send HTTPS request (TLS 1.3, no fallback).
    ///
    /// Stage 62: this used to send a bare ClientHello, give up, and
    /// silently retry the same request over PLAIN HTTP — exactly the
    /// downgrade Jeff forbade. Now the TLS handshake runs for real
    /// (see `crate::tls::TlsStream`); any handshake, certificate or
    /// transport failure returns `HttpError::TlsError` and the
    /// request is never sent in the clear.
    fn request_https(&self, req: &Request, depth: u32) -> Result<Response, HttpError> {
        let ip = resolve_host(&req.url.host)?;
        // The resolved-IP private-address check the plaintext
        // path always did; HTTPS used to skip it, so an app
        // principal could reach a private address over TLS.
        check_principal_resolved(req, ip)?;

        let mut stream = TlsStream::connect(&req.url.host, ip, req.url.port)
            .map_err(|e| {
                println!("[http] TLS handshake failed: {:?}", e);
                HttpError::TlsError
            })?;
        let result = self.request_https_on(&mut stream, req, depth);
        stream.close();
        result
    }

    fn request_https_on(
        &self,
        stream: &mut TlsStream,
        req: &Request,
        depth: u32,
    ) -> Result<Response, HttpError> {
        stream
            .write_all(&req.to_bytes())
            .map_err(|_| HttpError::TlsError)?;

        let mut response_data = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if n > buffer.len()
                        || response_data.len() + n > MAX_RESPONSE_BYTES
                    {
                        return Err(HttpError::InvalidResponse);
                    }
                    response_data.extend_from_slice(&buffer[..n]);
                }
                // A read error is not EOF: close_notify and a
                // clean close both arrive as Ok(0) from
                // TlsStream::read.
                Err(_) => return Err(HttpError::TlsError),
            }
        }

        let (response, _) =
            Response::parse_inner(&response_data, req.method == Method::Head)?;
        self.after_response(req, &response);
        if self.follow_redirects {
            if let Some(next) = redirect_request(req, &response)? {
                return self.request_depth(&next, depth + 1);
            }
        }
        Ok(response)
    }

    /// Book-keeping shared by both transports: record bytes
    /// against the app principal and store cookies (even on
    /// redirect responses, before following the redirect).
    fn after_response(&self, req: &Request, response: &Response) {
        if let Some(principal) = &req.principal {
            crate::platform::permissions::record_network_bytes(
                principal,
                response.body.len() as u64,
            );
        }
        if !req.no_cookies {
            let partition = req
                .principal
                .as_ref()
                .map(|p| p.storage_partition())
                .unwrap_or_else(|| String::from("browser"));
            cookies::store_from_response(&req.url, &response.set_cookies, &partition);
        }
    }

    /// Send GET request
    pub fn get(&self, url: &str) -> Result<Response, HttpError> {
        let req = Request::get(url)?;
        self.request(&req)
    }
    
    /// Send POST request
    pub fn post(&self, url: &str, body: Vec<u8>) -> Result<Response, HttpError> {
        let req = Request::post(url, body)?;
        self.request(&req)
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// HTTP error types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    Success = 0,
    InvalidUrl = 1,
    InvalidResponse = 2,
    ConnectionFailed = 3,
    Timeout = 4,
    TooManyRedirects = 5,
    TlsError = 6,
    /// Stage 73: Content-Encoding body could not be decoded
    /// (corrupt gzip/deflate, unsupported coding, or decoded
    /// size over the cap).
    DecompressionFailed = 7,
    Unknown = 255,
}

/// Cap on a decoded response body (Stage 73): bounds a
/// decompression bomb well inside the guest heap. Plain
/// bodies keep their existing (uncapped, read-to-close)
/// behaviour.
const MAX_DECODED_BODY: usize = 16 * 1024 * 1024;

/// Cap on a whole wire response (headers + body) and on a
/// plain/chunked body: bounds a hostile or broken server
/// well inside the guest heap, like MAX_DECODED_BODY does
/// for compressed bodies.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Cap on a response header block (and chunk trailers).
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Cap on the number of response header lines.
const MAX_HEADERS: usize = 256;
/// Hard cap on followed redirects, whatever is configured.
const MAX_REDIRECTS_CAP: u32 = 100;

/// Decode a response body per its Content-Encoding header
/// (Stage 73, Brotli Stage 74). Codings are listed in the
/// order they were applied, so they are removed in reverse.
/// `identity` (and no header) returns the body untouched;
/// `gzip`/`x-gzip` and `deflate` use the image module's
/// inflate; `br` uses the Brotli decoder; anything else is
/// an error rather than garbage handed to the parser. Empty
/// bodies (HEAD, 204, redirects) are never decoded.
fn decode_content_encoding(
    headers: &BTreeMap<String, String>,
    body: Vec<u8>,
) -> Result<Vec<u8>, HttpError> {
    if body.is_empty() {
        return Ok(body);
    }
    let Some(encoding) = headers.get("content-encoding") else {
        return Ok(body);
    };
    let mut decoded = body;
    for coding in encoding.rsplit(',') {
        let coding = coding.trim();
        if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
            continue;
        }
        let result = if coding.eq_ignore_ascii_case("gzip")
            || coding.eq_ignore_ascii_case("x-gzip")
        {
            crate::browser::image::gunzip(&decoded, MAX_DECODED_BODY)
        } else if coding.eq_ignore_ascii_case("deflate") {
            crate::browser::image::http_deflate(&decoded, MAX_DECODED_BODY)
        } else if coding.eq_ignore_ascii_case("br") {
            brotli::brotli_decompress(&decoded, MAX_DECODED_BODY)
        } else {
            println!("[http] unsupported Content-Encoding: {}", coding);
            return Err(HttpError::DecompressionFailed);
        };
        decoded = result.map_err(|e| {
            println!("[http] {} body decode failed: {}", coding, e);
            HttpError::DecompressionFailed
        })?;
    }
    Ok(decoded)
}

/// Resolve hostname to IP
fn resolve_host(host: &str) -> Result<Ipv4Address, HttpError> {
    if let Some(ip) = parse_ipv4(host) {
        return Ok(ip);
    }
    use crate::net::dns;
    if let Some(ip) = dns::resolve(host) {
        Ok(ip)
    } else {
        Err(HttpError::ConnectionFailed)
    }
}

/// Parse a dotted-quad IPv4 address strictly: four decimal
/// octets, no sign, no leading zeros (an octal reading in
/// some other parser must not disagree with the address the
/// private-address check sees).
fn parse_ipv4(s: &str) -> Option<Ipv4Address> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        let v: u16 = part.parse().ok()?;
        if v > 255 {
            return None;
        }
        bytes[i] = v as u8;
    }
    Some(Ipv4Address::new(bytes))
}

/// Default port for a scheme (80 for anything but https,
/// which Url::parse now restricts to http/https anyway).
fn default_port(scheme: &str) -> u16 {
    if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    }
}

/// Parse a URL port: decimal digits only, 1..=65535.
fn parse_port(s: &str) -> Result<u16, HttpError> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::InvalidUrl);
    }
    let v: u32 = s.parse().map_err(|_| HttpError::InvalidUrl)?;
    if v == 0 || v > 65535 {
        return Err(HttpError::InvalidUrl);
    }
    Ok(v as u16)
}

/// Host validation: a DNS name (labels of alphanumerics,
/// '-' and '_', total at most 253 chars) or a bare IPv6
/// literal (hex groups and colons, stored without brackets).
fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.contains(':') {
        // IPv6 literal: groups of 1-4 hex digits separated by
        // single colons, with at most one "::" compression
        // and an optional dotted-quad tail.
        if host.matches("::").count() > 1 || host.contains(":::") {
            return false;
        }
        for group in host.split(':') {
            if group.is_empty() {
                continue;
            }
            if group.contains('.') {
                if parse_ipv4(group).is_none() {
                    return false;
                }
            } else if group.len() > 4
                || !group.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
        }
        return true;
    }
    if host.starts_with('.') || host.contains("..") {
        return false;
    }
    for (i, label) in host.split('.').enumerate() {
        // A single trailing dot (FQDN root) is allowed.
        if label.is_empty() {
            if i == 0 || !host.ends_with('.') {
                return false;
            }
            continue;
        }
        if label.len() > 63
            || !label
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        {
            return false;
        }
    }
    true
}

/// RFC 9110 token characters, for header field names.
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-'
                | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_token_char)
}

/// Header values: visible ASCII, tab and obs-text only — no
/// CR/LF, so a value can never inject another header line.
fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
}

/// Headers the client itself owns; a caller-supplied copy
/// would duplicate or contradict the real one.
fn client_owned_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("transfer-encoding")
}

/// Parse a Content-Length value: one decimal number, or a
/// comma list whose entries all agree.
fn parse_content_length(value: &str) -> Result<u64, HttpError> {
    let mut agreed: Option<u64> = None;
    for part in value.split(',') {
        let p = part.trim();
        if p.is_empty() || p.len() > 19 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::InvalidResponse);
        }
        let n: u64 = p.parse().map_err(|_| HttpError::InvalidResponse)?;
        match agreed {
            None => agreed = Some(n),
            Some(a) if a != n => return Err(HttpError::InvalidResponse),
            _ => {}
        }
    }
    agreed.ok_or(HttpError::InvalidResponse)
}

/// App-principal check on the resolved address, shared by
/// the plaintext and TLS paths.
fn check_principal_resolved(req: &Request, ip: Ipv4Address) -> Result<(), HttpError> {
    if let Some(principal) = &req.principal {
        if crate::platform::permissions::check_resolved_ip(
            principal,
            &req.url.host,
            *ip.as_bytes(),
            req.user_navigation,
        )
        .is_err()
        {
            println!(
                "[http] {} resolved to a private address — blocked",
                req.url.host
            );
            return Err(HttpError::ConnectionFailed);
        }
    }
    Ok(())
}

/// Send the whole buffer, looping over partial sends; a
/// zero-progress or overshooting send is an error rather
/// than a silently truncated request.
fn send_all(fd: usize, data: &[u8]) -> Result<(), HttpError> {
    let mut sent = 0usize;
    while sent < data.len() {
        match socket::send(fd, &data[sent..], 0) {
            Ok(0) => return Err(HttpError::ConnectionFailed),
            Ok(n) => {
                if n > data.len() - sent {
                    return Err(HttpError::ConnectionFailed);
                }
                sent += n;
            }
            Err(_) => return Err(HttpError::ConnectionFailed),
        }
    }
    Ok(())
}

/// The next request for a redirect response, or None when
/// the response is not a followable redirect. 303 converts
/// any method but GET/HEAD to GET; 301/302 convert POST to
/// GET (fetch behaviour); 307/308 keep method and body.
/// Dropping the body also drops its Content-Type.
fn redirect_request(
    req: &Request,
    response: &Response,
) -> Result<Option<Request>, HttpError> {
    if !is_redirect(response.status) {
        return Ok(None);
    }
    let Some(location) = response.headers.get("location") else {
        return Ok(None);
    };
    let url = req.url.resolve(location)?;
    let convert = (response.status == 303
        && req.method != Method::Get
        && req.method != Method::Head)
        || ((response.status == 301 || response.status == 302)
            && req.method == Method::Post);
    let (method, body) = if convert {
        (Method::Get, Vec::new())
    } else {
        (req.method, req.body.clone())
    };
    let mut headers = redirect_headers(req, &url);
    if convert {
        headers.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));
    }
    Ok(Some(Request {
        method,
        initiator: redirect_initiator(req, &url),
        top_level: req.top_level,
        no_cookies: req.no_cookies,
        principal: req.principal.clone(),
        user_navigation: req.user_navigation,
        url,
        headers,
        body,
        version: req.version,
    }))
}

/// Check if status code is redirect
/// Stage 74 (SameSite): the initiator for a redirect hop.
/// A hop to a different site (schemeful registrable domain)
/// makes the rest of the chain cross-site: the previous
/// hop's URL becomes the initiator, so the target's Strict
/// cookies are withheld and its Lax cookies only go on a
/// top-level safe-method navigation. This is what stops a
/// typed navigation A -> 302 -> B from carrying B's Strict
/// cookies, and a fetch A -> B -> A from regaining A's.
/// A same-site hop keeps the original initiator untouched.
fn redirect_initiator(req: &Request, next: &Url) -> Option<String> {
    let same_site = req.url.scheme.eq_ignore_ascii_case(&next.scheme)
        && cookies::registrable_domain(&req.url.host)
            == cookies::registrable_domain(&next.host);
    if same_site {
        req.initiator.clone()
    } else {
        Some(alloc::format!("{}", req.url))
    }
}


/// Headers for a redirect hop: Authorization (and
/// Proxy-Authorization) are stripped when the hop crosses
/// origin — scheme, host or port — so credentials never
/// follow a redirect off-server or down to plaintext.
fn redirect_headers(req: &Request, next: &Url) -> BTreeMap<String, String> {
    let mut headers = req.headers.clone();
    let same_origin = req.url.scheme.eq_ignore_ascii_case(&next.scheme)
        && req.url.host.eq_ignore_ascii_case(&next.host)
        && req.url.port == next.port;
    if !same_origin {
        headers.retain(|k, _| {
            !k.eq_ignore_ascii_case("authorization")
                && !k.eq_ignore_ascii_case("proxy-authorization")
        });
    }
    headers
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

// Global HTTP client
lazy_static! {
    static ref HTTP_CLIENT: Client = Client::new();
}

/// Simple GET request
pub fn get(url: &str) -> Result<Response, HttpError> {
    HTTP_CLIENT.get(url)
}

/// Simple POST request
pub fn post(url: &str, body: Vec<u8>) -> Result<Response, HttpError> {
    HTTP_CLIENT.post(url, body)
}

/// Send an arbitrary request (method / headers / body) — used by
/// JS fetch() / XMLHttpRequest (Stage 61, V8 compatability).
pub fn request(req: &Request) -> Result<Response, HttpError> {
    HTTP_CLIENT.request(req)
}

/// Initialize HTTP client
pub fn init() {
    println!("[http] HTTP/HTTPS client initialized");
    println!("[http] Supported: HTTP/1.1, HTTPS via TLS 1.3 (ChaCha20-Poly1305, X25519)");
}

/// Print HTTP response
pub fn print_response(response: &Response) {
    println!("HTTP Response:");
    println!("  Status: {} {}", response.status, response.status_text);
    println!("  Version: {:?}", response.version);
    println!("  Headers:");
    for (name, value) in &response.headers {
        println!("    {}: {}", name, value);
    }
    println!("  Body length: {} bytes", response.body.len());
    
    // Try to print body as text
    if let Ok(text) = core::str::from_utf8(&response.body[..response.body.len().min(200)]) {
        println!("  Body preview: {}", text);
    }
}
