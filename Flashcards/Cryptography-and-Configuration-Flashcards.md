# Flashcards — Cryptography and Configuration

Recall drills for the cryptographic failures and configuration weaknesses a web tester actually encounters — padding oracles, hash length extension, ECB and CBC misuse, weak randomness, password storage, transport security, security response headers, CORS, and the classic misconfigurations — as single-line cards for the Obsidian spaced-repetition plugin.

Header requirements below follow the MDN HTTP reference and the HSTS preload submission rules; both are cited in [[Flashcards/Readme|the Flashcards Readme]].

## Block cipher modes and their failures

Why is ECB mode unsafe for anything longer than one block?::Identical plaintext blocks encrypt to identical ciphertext blocks, so structure in the plaintext survives encryption and blocks can be cut, pasted and reordered without the key.
What is the "ECB penguin"?::The standard demonstration image showing that an ECB-encrypted bitmap still displays its subject, because block-level repetition leaks the picture.
What does CBC bit flipping achieve?::Flipping a bit in one ciphertext block flips the same bit position in the next block's plaintext, while destroying the block you tampered with — enough to alter a structured field such as a role or amount.
Why must a CBC initialisation vector be unpredictable rather than merely unique?::A predictable IV lets an attacker who can submit chosen plaintext confirm guesses about earlier plaintext, which is the basis of the chosen-boundary attacks against CBC.
Define a padding oracle attack.::The application distinguishes a padding error from another decryption failure, so an attacker who can submit modified ciphertext learns one plaintext byte at a time, recovering the plaintext without the key.
Roughly how many requests does a padding oracle need per plaintext byte?::At most 256 and on average around 128, because the attacker searches one byte value at a time.
What does a padding oracle allow beyond decryption?::Forging ciphertext that decrypts to plaintext of the attacker's choosing, since the same oracle drives the encryption direction.
What is the correct fix for a padding oracle?::Use an authenticated mode such as AES-GCM, or encrypt-then-MAC with a constant-time tag check, so tampered ciphertext is rejected before padding is ever examined.
Why do generic error messages not fix a padding oracle by themselves?::The oracle can be a timing difference, a response-length difference, or a downstream side effect — the distinguisher has to be removed, not merely reworded.

## Hashing and password storage

Which hash constructions are vulnerable to length extension?::Merkle-Damgard designs including MD5, SHA-1, and the SHA-2 family, because the digest is the internal state and can be resumed.
What does a length extension attack let an attacker do?::Given a digest of a secret concatenated with a message, and the secret's length, compute a valid digest for that message plus padding plus attacker-chosen data — without ever knowing the secret.
Which construction is the fix for length extension?::HMAC, which keys the hash properly, or a sponge-based hash such as SHA-3 whose output does not expose the full internal state.
Which properties make a hash suitable for passwords?::Deliberate slowness with a tunable cost, a per-password salt, and memory hardness — which is why Argon2id, scrypt and bcrypt are used and general-purpose digests are not.
Why is an unsalted MD5 password store immediately fatal?::Identical passwords produce identical hashes, so a single lookup table breaks every reused password at once, as DVWA's users table demonstrates.
Which one implementation detail makes bcrypt easy to misuse?::It truncates its input beyond 72 bytes, so a long passphrase, or a pre-hash pipeline that produces a longer string, silently loses entropy.
Why must a password or token comparison be constant time?::A byte-by-byte comparison that returns early leaks the number of matching leading bytes through timing, which is enough to reconstruct the value.
Which functions perform a timing-safe comparison in PHP and Python?::PHP's hash-equals function and Python's compare-digest function in the hmac module.

## Randomness

Why is a general-purpose random number generator unsuitable for security tokens?::It is designed for statistical quality and speed, not unpredictability, so its output is reproducible once the internal state or seed is recovered.
Which PHP function is a Mersenne Twister and therefore unsafe for tokens?::The mt-rand family — its state can be reconstructed from a sufficient run of consecutive outputs, after which every future value is known.
Why is JavaScript's Math.random unsuitable for tokens?::It is explicitly not a cryptographically secure generator in any engine, so token values it produces are predictable.
Name the correct CSPRNG interface in PHP, Python, Node and Java.::PHP's random-bytes function, Python's secrets module, Node's crypto random-bytes function, and Java's SecureRandom class.
What are the two classic seeding mistakes?::Seeding from the current time, which an attacker can narrow to a small range, and seeding once at process start so every worker produces the same sequence.
How do you spot weak session-token randomness during a test?::Collect a large sample and look for structure — sequential or time-correlated segments, short effective length, or shared prefixes — which is precisely what Burp Sequencer automates.

## Transport security

Which RFC deprecates TLS 1.0 and TLS 1.1?::RFC 8996, "Deprecating TLS 1.0 and TLS 1.1".
What does the HSTS header instruct a browser to do?::Access the host only over HTTPS for the stated max-age, upgrading any plaintext attempt and refusing to let the user click through a certificate error.
What is the residual weakness that HSTS alone cannot close?::The very first visit before any HSTS header has been seen, which is what the preload list exists to cover.
What are the exact HSTS preload submission requirements?::A valid certificate, a same-host redirect from HTTP to HTTPS if port 80 is served, HTTPS on all subdomains, and a header on the base domain with a max-age of at least 31536000 seconds plus the includeSubDomains and preload directives.
Why is certificate hostname validation called out as its own weakness?::CWE-297 exists because verifying that a certificate chains to a trusted root while not checking that it matches the host defeats the entire point — any valid certificate then passes.

## Security response headers

Which header stops MIME sniffing, and what is its only valid value?::X-Content-Type-Options, with the value `nosniff`.
What does a nosniff header actually prevent?::A response with a benign declared type being reinterpreted as HTML or script by the browser's content sniffing, which is how an uploaded file becomes stored XSS.
What should be done with the X-XSS-Protection header today?::Remove it or set it to 0 — the legacy auditor it controlled is gone from modern browsers and its filtering behaviour introduced its own vulnerabilities.
What does Referrer-Policy control, and why is it a security header?::How much of the current URL is sent in the referrer on outbound requests — without it, tokens or identifiers embedded in URLs leak to third parties.
What does Permissions-Policy control?::Which powerful browser features, such as camera, microphone and geolocation, the document and its frames may use.
Which header combination isolates a document against cross-site leaks?::Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy, and Cross-Origin-Resource-Policy.
Which single header must never be trusted as a security control despite its name?::A client-supplied forwarded-for style header — it is attacker-controlled input, so IP-based decisions built on it are decorative.

## CORS and misconfiguration

What happens if a server returns a wildcard allow-origin on a credentialed request?::The browser rejects it — the wildcard cannot be used with credentials, so the response is unusable rather than permissive.
What is the dangerous CORS pattern that replaces the wildcard?::Reflecting the request's Origin header into the allow-origin response header while also allowing credentials, which grants every origin authenticated read access.
Which extra header must accompany a reflected or per-origin allow-origin, and why?::A `Vary: Origin` header, so a shared cache does not serve one origin's permissive response to a different origin.
Why is accepting the `null` origin especially dangerous?::A sandboxed iframe, a redirect chain and some local documents all present a null origin, so an attacker can obtain it deliberately.
Why does CORS never protect the server?::It relaxes the browser's same-origin read restriction; it is not access control, and any non-browser client ignores it entirely.
Name five configuration findings that need no exploit to report.::Directory listing enabled, an exposed version-control directory, backup or editor temporary files served, a debug or actuator endpoint reachable unauthenticated, and default or sample credentials still active.
Why is a stack trace in a production response a finding in its own right?::It discloses framework and version, file paths, and often query fragments or credentials — turning later exploitation from guesswork into a targeted attack.
What is the configuration equivalent of a patch for A06?::A maintained inventory of components with a build-time check against a vulnerability database, so unsupported and known-vulnerable versions are detected before deployment rather than during a test.
