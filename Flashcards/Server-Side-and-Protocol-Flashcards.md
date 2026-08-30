# Flashcards — Server-Side and Protocol Attacks

Recall drills for server-side request forgery, file inclusion and upload, insecure deserialization, XML external entities, HTTP request smuggling and desync, and web cache poisoning and deception — as single-line cards for the Obsidian spaced-repetition plugin.

Request-smuggling terminology follows PortSwigger's Web Security Academy, cloud metadata details follow the AWS EC2 user guide, and the .NET serialization cards follow Microsoft Learn; all three are cited in [[Flashcards/Readme|the Flashcards Readme]].

## Server-side request forgery

Define SSRF in one line.::The application fetches a URL that the user influences, so the attacker aims the server's own network position at an internal target.
Why is SSRF valuable even when the response body is not returned?::The server's position behind the perimeter is the prize — blind SSRF still reaches internal services, and status codes, error text and response timing form an oracle for port and host scanning.
What is the IPv4 link-local address of the cloud instance metadata service?::169.254.169.254 — used by AWS, and reachable by the same address on several other providers.
Which AWS metadata path prefix should a payload use, and why not a dated version?::The `latest` prefix, for example the metadata path under `/latest/meta-data/`, because AWS recommends `latest` rather than pinning a build date.
How does IMDSv2 defeat a plain SSRF?::A session token must first be obtained with a PUT request carrying the `X-aws-ec2-metadata-token-ttl-seconds` header, and then presented in the `X-aws-ec2-metadata-token` header — an SSRF that can only issue simple GET requests cannot complete that exchange.
Which additional IMDSv2 setting frustrates SSRF from inside a container?::The PUT response hop limit, which by default is one, so the metadata response does not survive the extra network hop into a container.
Name five ways an SSRF filter that blocks localhost by string is bypassed.::Alternative loopback spellings and decimal or octal IP encodings, a DNS name that resolves to a loopback or link-local address, a redirect from an allowed host to an internal one, credentials or a fragment placed before the host in the URL, and DNS rebinding.
What is DNS rebinding in the SSRF context?::The hostname resolves to a permitted address when the filter checks it and to an internal address moments later when the fetch happens, defeating any check that is separate from the connection.
What is the only robust SSRF defence?::Resolve and validate the destination against an allow-list, connect to the resolved address yourself, refuse redirects, and place outbound fetches behind an egress proxy in a segmented network.

## File inclusion and path traversal

DVWA fact — what does `GET /vulnerabilities/fi/?page=/etc/passwd` return at Security Low?::The contents of the container's password file, beginning with the root, daemon and bin entries — the parameter is passed straight to an include.
What distinguishes local from remote file inclusion?::Local inclusion reads a file already on the server, while remote inclusion pulls a URL — in PHP the remote case additionally requires `allow_url_include` to be enabled.
Which PHP wrapper reads a source file without executing it?::The filter wrapper with a base64-encode conversion, which returns the file's encoded bytes instead of its rendered output.
Name three traversal encodings that defeat a naive filter.::URL-encoded slashes, doubled sequences that survive a single non-recursive strip, and over-long or double-URL-encoded forms decoded twice by different layers.
What is log poisoning?::Writing a payload into a file the server already logs, such as the user-agent in an access log, and then including that log file so the payload executes.
Why did the null-byte truncation trick stop working in PHP?::PHP versions from 5.3.4 onward reject a null byte inside a path, so an appended extension can no longer be cut off that way.
What is the correct fix for file inclusion?::Never build a filesystem path from user input — map the input to an entry in a server-side allow-list, and resolve the final path to confirm it stays inside the intended directory.

## File upload

Why is the `Content-Type` of an upload never a validation control?::It is supplied by the client in the request and can be set to anything.
Why are magic bytes insufficient on their own?::A file can carry valid image magic bytes and still contain script that executes when the server treats the file as code, which is why the extension and the handler mapping matter more than the header.
Which upload turns a directory into an executable one on Apache?::An `.htaccess` file that adds a handler mapping for an otherwise inert extension.
What is the double-extension bypass?::A filename with two extensions, where a misconfigured handler picks the wrong one and treats the file as code.
Name the four controls that make uploads safe.::Store outside the web root and serve through a handler, generate the stored filename server-side, allow-list extensions and validate the content type by parsing, and serve downloads with a nosniff header and a content-disposition of attachment.
Why does path traversal in a filename matter?::A filename containing traversal sequences can escape the upload directory and overwrite a configuration file or land inside a directory that does execute code.

## Insecure deserialization

Define insecure deserialization.::Attacker-controlled bytes are reconstructed into live objects, so the attacker chooses which classes are instantiated and what state they carry before any application logic runs.
Which PHP magic methods make deserialization exploitable?::Wake-up and destructor methods, plus string conversion and property accessors, because they run automatically on objects the attacker chose.
What is a POP chain?::A property-oriented programming chain — a sequence of existing classes whose automatically-invoked methods are strung together by chosen property values into a useful primitive such as file write or command execution.
How is a Java serialized object recognised on the wire?::Its stream header begins with the bytes AC ED 00 05, which appear as a base64 string starting with the characters `rO0`.
Which tool generates Java gadget-chain payloads, and is it available here?::ysoserial — it is NOT installed on this course's authoring host, so the Java deserialization material cites its documented gadget names rather than demonstrating generated payloads.
Which Python function makes pickle deserialization arbitrary code execution?::The reduce hook, which a class may define to specify a callable and arguments used to rebuild the object.
What is the status of .NET BinaryFormatter?::Microsoft states it is insecure and cannot be made secure, and starting in .NET 9 the in-box implementation throws on use and the switches that previously re-enabled it have been removed.
What is the correct fix for insecure deserialization?::Do not deserialize untrusted data into arbitrary types — use a data-only format with a fixed schema, and if a binary format is unavoidable, sign the payload and bind deserialization to an explicit type allow-list.

## XML external entities

Define XXE.::An XML document declares an external entity that the parser resolves, so the parser fetches attacker-chosen local files or network URLs on the server's behalf.
Which 2021 OWASP category absorbed XXE, and why?::A05 Security Misconfiguration — because the flaw is almost always a parser left with unsafe defaults rather than application logic.
When is a parameter entity needed instead of a general entity?::In blind or error-based XXE, where the retrieved content must be smuggled out through an out-of-band request rather than reflected in the response.
What is XInclude used for by an attacker?::Reaching file inclusion when the attacker controls only a fragment of a document and therefore cannot declare a document type of their own.
Name two file formats that are XML underneath and therefore XXE candidates on upload.::SVG images and Office Open XML documents such as DOCX and XLSX.
What is the billion-laughs attack?::Nested entity definitions that expand exponentially, exhausting memory and causing denial of service without any external fetch.
What is the correct fix for XXE?::Disable document type declarations and external entity resolution in the parser entirely — an allow-list of entities is not needed because applications essentially never require them.

## Request smuggling and desync

Define CL.TE smuggling.::The front-end server uses the content-length header and the back-end uses the transfer-encoding header, so they disagree about where the request ends.
Define TE.CL smuggling.::The front-end uses transfer-encoding and the back-end uses content-length.
Define TE.TE smuggling.::Both servers support transfer-encoding, but one of them can be induced to ignore it by obfuscating the header.
Which two headers create the ambiguity that all HTTP/1 smuggling exploits?::Content-length, which gives the body size in bytes, and transfer-encoding with chunked encoding, which delimits the body itself.
Why does HTTP/2 downgrading reintroduce smuggling?::An HTTP/2 front-end translating to an HTTP/1 back-end regenerates the length headers, so H2.CL and H2.TE ambiguities appear in a protocol whose own length mechanism is unambiguous.
What is CL.0?::A variant in which the back-end ignores the request body entirely, treating a request with a body as having none, so the body is parsed as the start of the next request.
Which technique detects CL.TE without a second, victim request?::A timing probe — an incomplete chunked body makes the back-end wait for the terminating chunk, producing a delay that the safe case does not show.
Why is desync considered high severity even without a specific follow-up payload?::It poisons a shared connection, so the effect lands on other users' requests — credentials and session cookies can be captured or arbitrary responses injected at scale.
What is the structural fix for request smuggling?::Use HTTP/2 end to end without downgrading, or make the front-end normalise and reject ambiguous requests and never reuse back-end connections for different clients.

## Cache poisoning and cache deception

What is a cache key?::The subset of the request that the cache uses to decide whether a stored response matches — typically the method, host and path, and only some headers.
What is an unkeyed input, and why does it matter?::A part of the request that influences the response but is not part of the cache key, so an attacker can change the stored response for everyone who later matches the key.
Name three headers commonly unkeyed but reflected.::Forwarded-host, forwarded-scheme, and a host-override header used by a framework to build absolute URLs.
Define web cache deception.::The attacker induces the victim to request a URL that the application serves as their private page but the cache stores as a static asset, after which the attacker fetches the cached copy.
Which two behaviours must combine for cache deception to work?::The origin maps an appended, non-existent path segment back onto the real handler, and the cache decides cacheability from the file extension rather than from the response's cache-control directives.
Which response header keeps a per-user response out of a shared cache?::Cache-control with `private` and `no-store`, and where content genuinely varies by header, a correct `Vary` list.
Why is `Vary` alone an unreliable defence?::It relies on every cache implementing it correctly, it does not cover inputs outside the named headers, and an over-broad value destroys the hit rate rather than fixing the key.
