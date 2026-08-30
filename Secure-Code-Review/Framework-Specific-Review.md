# Framework-Specific-Review

A sink list is portable but a review is not: this note covers what actually changes when the codebase is Laravel, Spring, Express or ASP.NET Core — where each framework declares authorization, where it binds request data to models, where mass assignment therefore happens, and which framework-specific misconfigurations repay a grep before you read a single line of business logic.

> [!warning] Authorized use only
> The configuration weaknesses described here — debug endpoints, exposed actuators, over-posted fields — are exploited with ordinary HTTP requests, which makes them easy to trigger without meaning to. Confirm written scope before probing any of them, and treat a framework debug console as production-impacting even when the response looks harmless.

---

## Overview

Three questions decide most of a framework review, and each framework answers them in a different file:

1. **Where is authorization declared?** In a central route table, in an annotation on the handler, in a filter chain built in code, or nowhere at all (in which case every handler is its own decision point, and the omissions are the findings).
2. **How does request data become an object?** Automatic binding is convenient and it is also the largest invisible source in the application — a field never mentioned in the form can still be set by a parameter of the same name.
3. **What does the framework leak when misconfigured?** Every one of these stacks has a debug or introspection mode that turns a low-severity finding into remote code execution or credential disclosure.

| | Laravel | Spring (Boot / Security) | Express | ASP.NET Core |
| --- | --- | --- | --- | --- |
| Routes declared in | `routes/web.php`, `routes/api.php` | `@GetMapping`/`@PostMapping` on controllers | `app.get/post`, `Router` instances | `[Route]`/`[HttpGet]` attributes, or `Map*` in `Program.cs` |
| Authorization declared in | Route middleware, `Gate`/`Policy` classes, `$middleware` groups | `SecurityFilterChain` + `@PreAuthorize`/`@Secured` | Hand-written middleware only | `[Authorize]`/`[AllowAnonymous]`, policies, fallback policy |
| Binding entry point | `$request->all()`, `$request->validated()`, `Model::create()`, `->fill()` | `@ModelAttribute`, `@RequestBody`, `@RequestParam` | `req.body` / `req.query` (parsed by `qs`) | Model binding into action parameters, `[FromBody]`/`[FromForm]` |
| Mass-assignment control | `$fillable` / `$guarded` on the model | `@InitBinder` allowed/disallowed fields; DTOs | Nothing built in | `[Bind]`, `[BindNever]`, or a DTO |
| Debug/introspection risk | `APP_DEBUG=true` + Ignition | `/actuator/**` endpoints | Default error handler stack traces | `UseDeveloperExceptionPage` |

Two of these frameworks (Laravel, ASP.NET Core) put authorization in a place a grep can enumerate exhaustively. One (Spring) splits it between a filter chain and per-method annotations, so a grep alone will miss half of it. One (Express) has no authorization mechanism at all, which means the review question changes from "is the rule correct?" to "is there a rule?".

---

## How It Works

### Laravel

**Routing and authorization.** Everything is in `routes/`. A route's protection is whatever middleware is attached — by group, by `->middleware()` chain, or by a `$this->middleware()` call in the controller constructor. In Laravel 10 and earlier the groups are defined in `app/Http/Kernel.php`; in Laravel 11 and later they moved into `bootstrap/app.php`. The single most productive command in a Laravel review lists every route with its middleware:

```bash
php artisan route:list --columns=method,uri,name,action,middleware
```

Read that output looking for routes in the `web` group with no `auth` entry, `api` routes protected only by `throttle`, and admin-prefixed routes whose group middleware was declared on a *different* group. Authorization beyond authentication lives in `app/Policies/` and in `Gate::define()` calls; a policy that exists but is never invoked (`$this->authorize(...)`, `@can`, `Gate::allows`) protects nothing.

**Mass assignment.** Eloquent's guard is per-model:

```php
<?php
// VULNERABLE — $guarded = [] disables mass-assignment protection entirely
class User extends Model
{
    protected $guarded = [];
}

// …and the controller hands the whole request to the model
public function update(Request $request, User $user)
{
    $user->update($request->all());   // is_admin=1 in the body sets is_admin
    return redirect()->route('profile');
}
```

```php
<?php
// SECURE — allow-list on the model, validated allow-list at the controller
class User extends Model
{
    protected $fillable = ['name', 'email'];
    protected $hidden   = ['password', 'remember_token'];
}

public function update(Request $request, User $user)
{
    $this->authorize('update', $user);              // policy check, not just auth
    $data = $request->validate([
        'name'  => ['required', 'string', 'max:120'],
        'email' => ['required', 'email', 'max:190'],
    ]);
    $user->update($data);                            // only validated keys
    return redirect()->route('profile');
}
```

Grep targets: `$guarded = []`, `$guarded = ['id']` (everything else is fillable), `->fill($request->`, `::create($request->all())`, `->update($request->all())`, and `Model::unguard()`.

**Misconfigurations worth grepping.** `.env` and `config/app.php` first: `APP_DEBUG=true` in production is not a cosmetic problem — with a vulnerable Ignition it is **CVE-2021-3129**, "Ignition before 2.5.2, as used in Laravel and other products, allows unauthenticated remote attackers to execute arbitrary code because of insecure usage of `file_get_contents()` and `file_put_contents()`", CVSS v3.1 base 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), affecting Laravel before 8.4.2 in debug mode. A committed `APP_KEY` matters for a different reason: on Laravel through 5.5.40 and 5.6.0–5.6.29, **CVE-2018-15133** describes remote code execution "as a result of an `unserialize` call on a potentially untrusted `X-XSRF-TOKEN` value" (CVSS v3.1 base 8.1). Also check `.env` committed to git, `storage/` and `bootstrap/cache/` permissions, `config/filesystems.php` for a publicly writable disk, `Blade` templates using `{!! !!}` (unescaped output) rather than `{{ }}`, and any raw query builder use (`DB::raw`, `whereRaw`, `selectRaw`) carrying request data.

### Spring (Boot and Security)

**Routing and authorization.** Routes are annotations on controller methods, so the route table is the annotation set. Authorization is declared in *two* places and you must read both:

```java
// Path-based rules in the filter chain
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/admin/**").hasRole("ADMIN")
            .requestMatchers("/api/**").authenticated()
            .anyRequest().permitAll())          // ordering matters: first match wins
        .csrf(csrf -> csrf.disable());          // VULNERABLE for browser-facing forms
    return http.build();
}
```

```java
// Method-level rules — inert unless @EnableMethodSecurity is present
@PreAuthorize("hasRole('ADMIN')")
@GetMapping("/admin/users")
public List<User> list() { … }
```

Two classic gaps. First, **matcher mismatch**: a path rule written for one matcher style may not cover the variants the request mapper accepts — trailing slashes, path parameters, suffixes, or case differences — so `/admin/**` may not protect what you assume. Verify by request, not by reading. Second, **`@PreAuthorize` without `@EnableMethodSecurity`**: the annotation is then silently decorative. Grep for one and confirm the other exists.

**Data binding and mass assignment.** `@ModelAttribute` binds *every* matching request parameter onto the command object, including nested properties reachable through getters:

```java
// VULNERABLE — the whole entity is the command object
@PostMapping("/profile")
public String save(@ModelAttribute User user) {   // role=ADMIN in the body binds
    userRepository.save(user);
    return "redirect:/profile";
}
```

```java
// SECURE — bind a DTO that has only the editable fields, map explicitly
@PostMapping("/profile")
public String save(@Valid @ModelAttribute ProfileForm form, Principal principal) {
    User user = userRepository.findByUsername(principal.getName()).orElseThrow();
    user.setDisplayName(form.getDisplayName());
    user.setEmail(form.getEmail());
    userRepository.save(user);
    return "redirect:/profile";
}

// Belt and braces on legacy controllers that still bind entities
@InitBinder
void initBinder(WebDataBinder binder) {
    binder.setAllowedFields("displayName", "email");
}
```

Nested binding is what made **CVE-2022-22965** ("Spring4Shell") possible — "A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding", published 1 April 2022, CVSS v3.1 base 9.8, affecting Spring Framework 5.3.x before 5.3.18 and 5.2.x before 5.2.20, with the known exploit requiring deployment as a WAR on Tomcat. The mechanism is the general one: binding walks property paths, and a property path can reach objects the developer never intended to expose.

**Misconfigurations worth grepping.** `application.properties`/`application.yml` for `management.endpoints.web.exposure.include=*` (Actuator endpoints such as `/actuator/env`, `/actuator/heapdump` and `/actuator/mappings` disclose configuration, credentials and the entire route map), `spring.h2.console.enabled=true`, committed datasource passwords, `server.error.include-stacktrace=always`, `csrf().disable()` on a browser-facing chain, and Jackson polymorphic typing (`enableDefaultTyping`, `@JsonTypeInfo` with a permissive base) which is the deserialization sink covered in [[Java-Sink-Taxonomy]].

### Express

**Routing and authorization.** Express provides neither. Authorization is whatever middleware the developer wrote, and it applies strictly by **registration order** — a guard registered after a route never runs for that route. Reconstruct the pipeline in file order:

```javascript
// VULNERABLE — the guard is registered after the route it was meant to protect
app.get('/admin/users', (req, res) => res.json(db.users.all()));
app.use(requireAdmin);                     // too late for the route above
```

```javascript
// SECURE — mount the guard on the router before any handler, and again per route
const admin = express.Router();
admin.use(requireAuth, requireAdmin);      // applies to every route on this router
admin.get('/users', (req, res) => res.json(db.users.all()));
app.use('/admin', admin);
```

Read every `requireAuth`-style middleware body rather than trusting its name: the commonest defect is a middleware that logs a failure but forgets to `return` before calling `next()`, which lets the request continue to the handler.

**Mass assignment.** There is no `$fillable`. The bug is a direct spread or a Mongoose model constructed from the body:

```javascript
// VULNERABLE — every body key becomes a document field
app.post('/api/users', async (req, res) => {
  const user = await User.create(req.body);       // {"role":"admin"} lands in the document
  res.json(user);
});
```

```javascript
// SECURE — validate to a schema that strips unknown keys, then pick explicitly
const schema = z.object({ name: z.string().max(120), email: z.string().email() }).strict();

app.post('/api/users', async (req, res) => {
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid' });
  const user = await User.create({ ...parsed.data, role: 'user' });
  res.json({ id: user.id, name: user.name, email: user.email });
});
```

**Misconfigurations worth grepping.** `express.urlencoded({ extended: true })` uses `qs`, which parses `a[b][c]=1` into nested objects — that is what turns a flat form post into a prototype-pollution payload against any recursive merge downstream ([[Node-JS-Sink-Taxonomy]]). Also: a missing final error-handling middleware, so stack traces reach the client; `NODE_ENV` not set to `production`, which makes Express's default error handler verbose; `app.set('trust proxy', true)` set unconditionally, which lets a client forge `X-Forwarded-For` and defeat IP-based rate limiting; `express.static` serving the project root or dotfiles; CORS configured with `origin: true` plus `credentials: true`, which reflects any origin; and `helmet` absent, meaning no security headers at all. Session configuration deserves a line of its own — `cookie: { secure, httpOnly, sameSite }` and a `secret` that is not a literal in the repository.

### ASP.NET Core

**Routing and authorization.** Authorization is attribute-driven and therefore enumerable, but it depends on middleware order in `Program.cs`:

```csharp
// Order is load-bearing: routing, then authentication, then authorization, then endpoints
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
```

`[Authorize]` on a controller applies to every action; `[AllowAnonymous]` on an action overrides it and is the highest-value grep in the codebase. A `FallbackPolicy` set to `RequireAuthenticatedUser` inverts the default so that an unattributed endpoint is protected rather than open — its absence means every action without an attribute is anonymous.

**Model binding and over-posting.** Binding populates every public settable property whose name matches a submitted key, from form fields, query string, route values and JSON body:

```csharp
// VULNERABLE — the entity is the model parameter, so IsAdmin binds from the request
[HttpPost]
public async Task<IActionResult> Update(User model)
{
    _db.Users.Update(model);          // IsAdmin=true in the body is honoured
    await _db.SaveChangesAsync();
    return RedirectToAction(nameof(Index));
}
```

```csharp
// SECURE — a DTO exposing only editable fields, mapped onto the loaded entity
public sealed class ProfileDto
{
    [Required, StringLength(120)] public string DisplayName { get; set; } = "";
    [Required, EmailAddress]      public string Email       { get; set; } = "";
}

[HttpPost, Authorize, ValidateAntiForgeryToken]
public async Task<IActionResult> Update(ProfileDto dto)
{
    if (!ModelState.IsValid) return View(dto);
    var user = await _db.Users.FindAsync(User.GetUserId());
    if (user is null) return NotFound();
    user.DisplayName = dto.DisplayName;
    user.Email       = dto.Email;
    await _db.SaveChangesAsync();
    return RedirectToAction(nameof(Index));
}
```

`[Bind(nameof(User.DisplayName), nameof(User.Email))]` and `[BindNever]` are the in-place mitigations when a DTO is not practical; both are allow-lists you can grep for and confirm.

**Misconfigurations worth grepping.** `app.UseDeveloperExceptionPage()` outside a `IsDevelopment()` guard; connection strings and API keys as literals in `appsettings.json` (rather than user secrets, environment variables or a vault); `AllowAnyOrigin().AllowCredentials()` in the CORS policy; a missing `[ValidateAntiForgeryToken]` or `AutoValidateAntiforgeryTokenAttribute` filter on state-changing actions; `RequireHttpsMetadata = false` on JWT bearer options; and, for anything Web Forms or hybrid, `machineKey` material in `web.config` — see [[ASP-NET-ViewState-Attacks]].

---

## Finding It

Fingerprint, then enumerate routes with authorization attached, then diff that list against the routes the application actually exposes.

```bash
# Which framework, which version?
cat composer.json 2>/dev/null | head -30            # Laravel
cat pom.xml build.gradle 2>/dev/null | head -40     # Spring
cat package.json 2>/dev/null | head -30             # Express
rg -n "<TargetFramework|<PackageReference" --glob '*.csproj'
```

```bash
# Laravel — routes, guards, mass assignment, debug
rg -n "Route::(get|post|put|patch|delete|resource|apiResource)" routes/
rg -n "middleware\(|->middleware|Gate::|authorize\(|@can|Policy" app/ routes/
rg -n '\$guarded|\$fillable|unguard|->fill\(|::create\(\$request|->update\(\$request'
rg -n "APP_DEBUG|APP_KEY|APP_ENV" .env .env.example config/ 2>/dev/null
rg -n "DB::raw|whereRaw|selectRaw|\{!!"

# Spring — filter chain, method security, binding, actuator
rg -n "@(Get|Post|Put|Patch|Delete|Request)Mapping|@RestController|@Controller"
rg -n "authorizeHttpRequests|requestMatchers|antMatchers|permitAll|hasRole|hasAuthority"
rg -n "@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed|@EnableMethodSecurity"
rg -n "@ModelAttribute|@RequestBody|@InitBinder|setAllowedFields|setDisallowedFields"
rg -n "csrf\(\)\.disable|management\.endpoints|exposure\.include|h2\.console"

# Express — middleware order, guards, binding, config
rg -n "app\.(use|get|post|put|patch|delete)\(|router\.(use|get|post)" --sort path
rg -n "requireAuth|isAuthenticated|ensureLoggedIn|checkRole|jwt\.verify|passport\."
rg -n "req\.body\)|\.\.\.req\.body|Object\.assign\(.*req\.body|new \w+\(req\.body\)"
rg -n "extended:\s*true|trust proxy|helmet|cors\(|origin:\s*true|NODE_ENV"

# ASP.NET Core — attributes, pipeline order, binding, config
rg -n "\[Authorize|\[AllowAnonymous|FallbackPolicy|RequireAuthenticatedUser"
rg -n "UseAuthentication|UseAuthorization|UseRouting|MapControllers|MapRazorPages"
rg -n "\[Bind|\[BindNever|TryUpdateModel|\[FromBody\]|\[FromForm\]"
rg -n "UseDeveloperExceptionPage|AllowAnyOrigin|AllowCredentials|ValidateAntiForgeryToken|RequireHttpsMetadata"
```

Then build the **authorization matrix**: every route on one axis, every role (anonymous, user, admin) on the other, and the declared guard in each cell. Blank cells are your candidate list. The matrix is worth more than any individual grep hit, because the finding is nearly always an *absence*, and greps do not report absences. [[Authentication-Bypass-Chain-Discovery]] takes this matrix as its input.

Confirm from outside as well as inside. Request each candidate route unauthenticated and as a low-privilege user, and compare responses — [[Burp-Repeater]] for one-off checks. Verify path-matching assumptions the same way: a trailing slash, a case change, a `;jsessionid` parameter or an encoded separator can all change which rule matches.

---

## Exploitation

The framework-specific chain that recurs most often, in four steps:

1. **Locate an unguarded write.** From the authorization matrix, find a state-changing route with no guard, or an `[AllowAnonymous]` on an action inside an `[Authorize]` controller, or an Express route registered above its middleware.
2. **Over-post a privilege field.** Add the privilege attribute to the request body using the exact property name from the model — `is_admin`, `role`, `IsAdmin`, `authorities`. Confirm by re-reading the profile rather than by trusting a `200`.

```bash
curl -s -X POST https://target.example/profile \
  -b 'session=<low-priv-session>' \
  --data 'display_name=alice&email=alice@example.com&role=admin' -o /dev/null -w '%{http_code}\n'
curl -s -b 'session=<low-priv-session>' https://target.example/api/me | head
```

3. **Use the new privilege.** Reach an admin route that exposes a stronger sink — an import that deserializes, an upload that writes into the web root, a diagnostics endpoint that shells out.
4. **Convert to code execution** through the language-specific sink, then write one parameterised, idempotent script from unauthenticated to proof-of-execution against a freshly reset instance.

Alternative entry points by framework: on Laravel, a debug page in production yields configuration and, with a vulnerable Ignition, direct RCE; on Spring, `/actuator/env` and `/actuator/heapdump` yield credentials without any application bug; on Express, a forged `X-Forwarded-For` under blanket `trust proxy` defeats rate limiting and reopens brute force; on ASP.NET Core, a developer exception page yields the full stack, configuration and connection strings.

---

## Impact

| Weakness | Typical impact | Severity driver |
| --- | --- | --- |
| Route with no authorization middleware | Unauthenticated access to privileged functionality | What the route does |
| `@PreAuthorize` without method security enabled | Every method-level rule silently inert | Whether the filter chain also covers the path |
| Path-matcher mismatch in the filter chain | Guard bypass by trailing slash, case or suffix | Whether the unmatched form reaches the same handler |
| `$guarded = []`, entity as command object, `req.body` spread, entity as MVC model | Privilege escalation by over-posting | Presence of a privilege field on the bound type |
| Missing anti-forgery validation | CSRF against state-changing actions | Cookie `SameSite` setting |
| `APP_DEBUG=true` with vulnerable Ignition | Unauthenticated RCE (CVE-2021-3129) | Laravel and Ignition versions |
| Committed `APP_KEY` on affected Laravel | RCE via `X-XSRF-TOKEN` unserialize (CVE-2018-15133) | Laravel version |
| Actuator endpoints exposed | Credential and configuration disclosure, full route map | Which endpoints are included |
| Spring data binding on JDK 9+ WAR deployment | RCE (CVE-2022-22965) | Framework version and deployment shape |
| Developer exception page in production | Source, configuration and connection-string disclosure | Whether secrets are in configuration files |
| Blanket `trust proxy` | Rate-limit and IP-allow-list bypass | Whether IP is used for a security decision |
| Reflected CORS origin with credentials | Cross-origin read of authenticated responses | Sensitivity of the responses |

---

## Detection

- **Assert the rules in tests.** The durable control is a test suite that requests every route anonymously and as each role, asserting the expected status. It runs in CI, it catches the guard someone forgets on a new endpoint, and it makes matcher mismatches visible the moment they are introduced.
- **Log authorization decisions, not just failures.** A route that *never* produces a denial is either genuinely public or unprotected; the absence of denials over a long window is the signal. Spring Security, ASP.NET Core authorization handlers and Laravel gates can all emit a decision event.
- **Alert on unexpected fields.** Bind unknown-property handling to a log line — `additionalProperties: false` in schema validation, Jackson's `FAIL_ON_UNKNOWN_PROPERTIES`, `ModelState` errors for unmapped keys. A request carrying `role` to an endpoint that never accepts it is over-posting, whether or not it succeeded.
- **Watch privilege columns.** Database triggers or application events on writes to `role`, `is_admin` and equivalents, alerting when the writer is not an administrative code path, catch successful mass assignment even when the request log looks ordinary.
- **Probe your own debug surfaces.** A scheduled external check for `/actuator/**`, `/_ignition/execute-solution`, `/_debugbar`, `/swagger`, `/h2-console` and framework error pages catches the misconfiguration reintroduced by a deployment. Treat a `200` from any of them as an incident.
- **Configuration drift alerting.** Fail the deployment when `APP_DEBUG=true`, `NODE_ENV != production`, `management.endpoints.web.exposure.include=*` or a developer exception page appears in a production profile.
- **Dependency telemetry.** The framework CVEs above are all version-gated, so an SBOM and an SCA step catch them without code reading — see [[Dependency-and-SCA-Review]].

---

## Remediation

- **Default to deny.** ASP.NET Core: set a `FallbackPolicy` requiring an authenticated user. Spring: end the chain with `.anyRequest().authenticated()` and enumerate exceptions before it. Laravel: apply `auth` at the route-group level and grant anonymity explicitly. Express: mount the guard on the router before any handler, and treat "no guard" as a build failure via a route-inventory test.
- **Authorize the object, not just the session.** Authentication middleware proves *who*; a policy, a `@PreAuthorize` expression or an ownership check proves *whether*. Missing that second check is [[Insecure-Direct-Object-References(IDOR)]] wearing framework clothing.
- **Never bind an entity to a request.** Use a DTO or form object containing only editable fields, validate it, and map explicitly onto the loaded entity. Where a DTO is impractical, use the framework's allow-list — `$fillable`, `setAllowedFields`, `[Bind]` — and never the deny-list.
- **Strip unknown keys at the edge** with strict schema validation, so an unexpected field is an error rather than a silent bind.
- **Keep debug surfaces out of production builds.** Guard the developer exception page behind an environment check, disable Actuator endpoints beyond `health` (and secure even that), set `APP_DEBUG=false`, and remove `spring.h2.console`.
- **Keep secrets out of the repository.** Environment variables, user secrets or a vault; `.env` and `appsettings.*.json` in `.gitignore`; and rotate anything that has ever been committed — see [[Git-History-Secret-Mining]].
- **Configure CORS and proxies deliberately.** An explicit origin allow-list, never a reflected origin with credentials; `trust proxy` set to the specific hop count or address of your own load balancer.
- **Keep anti-forgery on** for cookie-authenticated state changes, and pair it with `SameSite` cookies rather than relying on either alone.
- **Patch the framework.** Every framework-specific CVE above is fixed by an upgrade; pin versions, commit the lockfile, and run the SCA step in CI.

---

## References

- [Laravel documentation — Eloquent mass assignment](https://laravel.com/docs/eloquent#mass-assignment)
- [Laravel documentation — authorization](https://laravel.com/docs/authorization)
- [NVD — CVE-2021-3129 (Ignition RCE in Laravel debug mode)](https://nvd.nist.gov/vuln/detail/CVE-2021-3129)
- [NVD — CVE-2018-15133 (Laravel `X-XSRF-TOKEN` unserialize RCE)](https://nvd.nist.gov/vuln/detail/CVE-2018-15133)
- [Spring Security reference — authorize HTTP requests](https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html)
- [Spring Security reference — method security](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)
- [NVD — CVE-2022-22965 (Spring Framework RCE via data binding)](https://nvd.nist.gov/vuln/detail/CVE-2022-22965)
- [Spring Boot reference — Actuator endpoint exposure](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)
- [Express — security best practices in production](https://expressjs.com/en/advanced/best-practice-security.html)
- [Microsoft Learn — ASP.NET Core model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding)
- [Microsoft Learn — ASP.NET Core authorization](https://learn.microsoft.com/en-us/aspnet/core/security/authorization/introduction)
- [OWASP — Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)

---

## Related

- [[Source-Code-Review-Methodology]] — the review workflow this note specialises per framework.
- [[Source-to-Sink-Taint-Tracing]] — tracing the bound object onward to a dangerous sink.
- [[PHP-Sink-Taxonomy]] — the sinks a Laravel review ends at.
- [[Java-Sink-Taxonomy]] — the sinks a Spring review ends at, including Jackson polymorphic typing.
- [[Node-JS-Sink-Taxonomy]] — the sinks an Express review ends at, including the `qs` nesting behaviour.
- [[DotNet-Sink-Taxonomy]] — the sinks an ASP.NET review ends at.
- [[Python-Sink-Taxonomy]] — the equivalent for Django and Flask codebases.
- [[Authentication-Bypass-Chain-Discovery]] — turning the authorization matrix into a chain.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — the black-box view of these same gaps.
- [[Insecure-Direct-Object-References(IDOR)]] — the missing ownership check behind most framework authz findings.
- [[User-role-controlled-by-request-parameter]] — mass assignment observed from outside.
- [[ASP-NET-ViewState-Attacks]] — the Web Forms configuration surface adjacent to ASP.NET Core review.
- [[Git-History-Secret-Mining]] — recovering `APP_KEY`, connection strings and machine keys from history.
- [[Dependency-and-SCA-Review]] — catching the version-gated framework CVEs listed above.
- [[Burp-Repeater]] — confirming guard bypasses and over-posting one request at a time.
