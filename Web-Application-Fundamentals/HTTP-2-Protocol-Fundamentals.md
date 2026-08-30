# HTTP/2 Protocol Fundamentals

HTTP/2 (RFC 9113, obsoleting RFC 7540) keeps the request/response semantics of [[HTTP-(HyperText-Transfer-Protocol)|HTTP/1.1]] — the same methods, status codes and headers — but replaces the textual, CRLF-delimited wire format with a **binary, length-prefixed framing layer**. Every technique that treats HTTP/2 as an attack surface (h2-to-h1 downgrade smuggling, HPACK-value CRLF injection, `h2c` cleartext abuse) is a story about that framing layer either holding or breaking, so this note exists to define it once rather than re-derive it in each technique note that assumes it.

---

## Why a binary framing layer

In HTTP/1.1, a message's boundaries are found by parsing text — `Content-Length` or `Transfer-Encoding: chunked` headers that a receiver has to interpret. Two implementations reading the same bytes can disagree about that interpretation, and that disagreement is the root cause of [[HTTP-Request-Smuggling]]. HTTP/2 removes the ambiguity by making length a **structural property of the wire format** instead of something a parser infers from header text: every unit of data on an HTTP/2 connection is wrapped in a frame whose length is declared in a fixed binary header, not discovered by scanning for a delimiter.

## The frame header

Every HTTP/2 frame begins with a fixed 9-octet header, immediately followed by a frame payload of the declared length (RFC 9113 §4.1):

```text
+-----------------------------------------------+
|                 Length (24)                   |
+---------------+---------------+---------------+
|   Type (8)    |   Flags (8)   |
+-+-------------+---------------+-------------------------------+
|R|                 Stream Identifier (31)                      |
+=+=============================================================+
|                   Frame Payload (0...)                      ...
+---------------------------------------------------------------+
```

- **Length** — a 24-bit unsigned count of the payload's octets, *not including* the 9-octet header itself. A frame may not exceed 2^14 (16,384) octets unless the receiver has advertised a larger `SETTINGS_MAX_FRAME_SIZE`; the hard ceiling is 2^24 − 1.
- **Type** — an 8-bit code identifying the frame's kind (table below). A receiver must ignore and discard frames of an unknown type rather than erroring.
- **Flags** — 8 bits of type-specific booleans.
- **R** — one reserved bit, unset on send and ignored on receipt.
- **Stream Identifier** — a 31-bit unsigned value. `0x00` is reserved for frames that apply to the whole connection rather than one stream.

## Frame types

The base specification (RFC 9113) and its companions register the following frame types (IANA HTTP/2 Frame Type registry):

| Code | Frame | Purpose |
| --- | --- | --- |
| `0x00` | DATA | Carries a request or response body |
| `0x01` | HEADERS | Opens a stream; carries the HPACK-compressed header block |
| `0x02` | PRIORITY | Signals a stream's precedence (deprecated in RFC 9113; superseded by RFC 9218) |
| `0x03` | RST_STREAM | Aborts a single stream without closing the connection |
| `0x04` | SETTINGS | Negotiates connection-level parameters |
| `0x05` | PUSH_PROMISE | Announces a server-initiated stream (see Server Push, below) |
| `0x06` | PING | Round-trip liveness/latency probe |
| `0x07` | GOAWAY | Announces connection shutdown and the last stream ID processed |
| `0x08` | WINDOW_UPDATE | Grants flow-control credit |
| `0x09` | CONTINUATION | Carries the overflow of a HEADERS/PUSH_PROMISE block too large for one frame |

A request is a HEADERS frame carrying HPACK-compressed pseudo-headers plus ordinary header fields, followed by zero or more DATA frames. The frame carrying the last byte of the message sets the `END_STREAM` flag. Field blocks (HEADERS/PUSH_PROMISE optionally continued by CONTINUATION frames) must arrive as a contiguous run with no other frame interleaved — RFC 9113 makes a violation of that ordering a connection error of type `COMPRESSION_ERROR`, because the receiver cannot decode HPACK state out of order.

## Streams and multiplexing

A **stream** is an independent, bidirectional sequence of frames identified by the Stream Identifier field, multiplexed with every other stream over one TCP (or QUIC, for HTTP/3) connection (RFC 9113 §5). Clients assign their own streams **odd** identifiers; server-initiated streams (used by PUSH_PROMISE) are **even**. Identifiers must increase monotonically on a given connection — reusing one, or sending an unexpectedly low ID, is a connection error. An endpoint may skip an identifier, which implicitly closes it. `SETTINGS_MAX_CONCURRENT_STREAMS` bounds how many streams either side may have open at once; RFC 9113 recommends a value no smaller than 100 so as not to unnecessarily constrain parallelism.

Because streams are largely independent, one blocked or slow request no longer stalls every other request queued behind it on the same connection — the specific problem HTTP/1.1 pipelining could not solve. RFC 9113 is explicit that this addresses *application-layer* head-of-line blocking only; head-of-line blocking at the TCP layer is unaffected (which is part of the motivation for HTTP/3 running over QUIC instead).

## Header compression: HPACK and pseudo-headers

Header fields are compressed using **HPACK** (RFC 7541), a format designed specifically for HTTP/2 rather than a general-purpose compressor — general compression of attacker-influenced header text was the mechanism behind the CRIME/BREACH class of attacks against earlier TLS-level compression, and HPACK's design deliberately avoids that class of leak. HPACK maintains a per-connection dynamic table (starting at 4,096 bytes) of previously-sent header fields so repeated headers can be referenced by index instead of re-sent.

Request-line information that HTTP/1.1 carries in the request line and `Host` header is instead carried as **pseudo-header fields** — ordinary-looking header fields whose name begins with `:`, defined in RFC 9113 §8.3.1:

| Pseudo-header | Role |
| --- | --- |
| `:method` | The request method (`GET`, `POST`, …) |
| `:scheme` | The URI scheme (`http`, `https`) |
| `:authority` | The authority component — takes over the role HTTP/1.1's `Host` header plays; when a request is converted from HTTP/1.1, `Host` should become `:authority` rather than being sent as a separate field, and if both are present a server must ensure they agree |
| `:path` | The path and query components |

Because these are length-prefixed HPACK fields rather than text on a request line, a value containing what would be a CR or LF in HTTP/1.1 is just two more bytes of binary data inside HTTP/2 — it cannot, by itself, split a request while it stays in HTTP/2 form. Whether that stays true depends entirely on what happens to those bytes when something re-serialises the request into HTTP/1.1 text, which is the mechanism [[HTTP-2-Desync-Attacks]] documents.

## Message length is structural, not declared

RFC 9113 §8.1.1 treats a request or response as **malformed** if a `content-length` header field is present and its value does not equal the sum of the DATA frame payload lengths actually sent for that stream — the frame lengths are authoritative, and a mismatched `content-length` is a protocol violation rather than something a parser is left to interpret. RFC 9113 §8.2.2 goes further and prohibits `transfer-encoding` outright as a connection-specific (hop-by-hop) field — it must not appear on an HTTP/2 message at all, with no exception. The narrow exception in §8.2.2 is for a different header field, `TE`: it MAY be present in an HTTP/2 request, but only with the exact value `trailers` — the one legitimate signal a client can still send about trailer-field support. Between those two rules there is exactly one way to be a well-formed HTTP/2 message about how long its body is — which is the property an h2-to-HTTP/1.1 downgrade has to preserve, and the property [[HTTP-2-Desync-Attacks]] documents downgrade implementations failing to preserve.

## Flow control

Multiplexing many streams over one connection creates contention for that connection's bandwidth, so RFC 9113 §5.2 layers credit-based flow control on top of framing. It operates independently at the **stream** level and the **connection** level, is **hop-by-hop** (each side of a connection controls only its own hop, not the end-to-end path), and applies only to DATA frames — control frames are never flow-controlled, so they cannot be blocked behind a stalled body transfer. The default initial window is 65,535 octets per stream, adjustable via the `SETTINGS_INITIAL_WINDOW_SIZE` parameter and topped up with WINDOW_UPDATE frames as data is consumed.

## Starting a connection

Two identification tokens exist (RFC 9113 §3.1): **`h2`** for HTTP/2 negotiated over TLS via ALPN, and **`h2c`** for HTTP/2 over cleartext TCP. For the `https` scheme, `h2` is negotiated during the TLS handshake (§3.2). For cleartext, RFC 9113 specifies exactly one bootstrap: **"prior knowledge"** (§3.3) — a client that already knows the server speaks HTTP/2 simply opens a TCP connection and sends the 24-octet connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) followed by a SETTINGS frame, with no negotiation step at all.

> [!warning] The HTTP/1.1 `Upgrade`-based bootstrap for `h2c` is deprecated, not current
> RFC 7540 defined a second cleartext path: an HTTP/1.1 request carrying `Connection: Upgrade`, `Upgrade: h2c` and an `HTTP2-Settings` header, answered with `101 Switching Protocols`. RFC 9113 §3.1 states plainly that this usage "was never widely deployed and is deprecated by this document," and the same is said of the accompanying `HTTP2-Settings` header field — both survive only as IANA token registrations (recorded, not re-specified, in §11.2), not as a mechanism RFC 9113 itself specifies going forward. Real intermediaries still implement it for backward compatibility, which is why it remains a live target for the `h2c` smuggling technique in [[HTTP-2-Desync-Attacks]] — but describe it as a legacy, deprecated mechanism when citing the current spec, not as something RFC 9113 defines going forward.

## Server Push: specified, but removed from browsers

RFC 9113 §8.4 still specifies Server Push (a server proactively sending a PUSH_PROMISE frame for a resource it anticipates the client will request). MDN documents that Server Push "proved tricky to implement in practice" and has been removed from most major browser engines, replaced by `rel="preload"` and the `103 Early Hints` status code. Treat Server Push as present in the written specification but not reliably available as an attack or defence surface in current browsers — verify against the specific client in scope rather than assuming either way.

---

## References

- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html) — §3.1 (HTTP/2 version identification, incl. the deprecated `h2c` Upgrade bootstrap), §4.1 (frame format), §5 (streams and multiplexing), §5.2 (flow control), §6 (frame definitions), §8.1.1 (malformed messages), §8.2.2 (connection-specific header fields, incl. the `TE: trailers` exception), §8.3.1 (request pseudo-headers), §8.4 (server push), §11.2 (IANA registration of the `h2c` upgrade token)
- [RFC 7541 — HPACK: Header Compression for HTTP/2](https://www.rfc-editor.org/rfc/rfc7541.html)
- [IANA — HTTP/2 Parameters registry](https://www.iana.org/assignments/http2-parameters/http2-parameters.xhtml) — authoritative frame-type and settings code assignments
- [MDN — HTTP/2 glossary entry](https://developer.mozilla.org/en-US/docs/Glossary/HTTP_2)
- [RFC 9218 — Extensible Prioritization Scheme for HTTP](https://www.rfc-editor.org/rfc/rfc9218.html) — current priority signalling, superseding the deprecated PRIORITY frame scheme

## Related

- [[HTTP-(HyperText-Transfer-Protocol)]] — the HTTP/1.1 request/response semantics this framing layer carries unchanged.
- [[HTTP-2-Desync-Attacks]] — what happens when the h2-to-HTTP/1.1 downgrade fails to preserve the structural guarantees documented here.
- [[HTTP-Request-Smuggling]] — the HTTP/1.1 framing-ambiguity root cause this binary layer was designed to close.
- [[Parser-Differentials]] — the general parser-differential pattern this note's "message length is structural" section is one instance of.
- [[Web-Application-Fundamentals/Readme|Web Application Fundamentals]] — module hub.
