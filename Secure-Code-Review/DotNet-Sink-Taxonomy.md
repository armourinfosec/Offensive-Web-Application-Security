# DotNet-Sink-Taxonomy

This note catalogues the dangerous sinks a reviewer hunts in a .NET codebase — the polymorphic serializers, the `ObjectDataProvider` gadget surface, `Process.Start`, XML parser defaults, runtime Razor and expression evaluation, and ViewState handling — with the vulnerable pattern set beside its safe replacement.

> [!warning] Authorized use only
> The payloads below are working remote-code-execution primitives against an IIS worker process or a Kestrel host. Use them only against code you own or have explicit written authorization to test, on an isolated instance. Forging a ViewState blob or posting a gadget chain to a production endpoint is unambiguous remote code execution and, in most jurisdictions, a computer-misuse offence without permission.

---

## Overview

.NET's dangerous sinks cluster around one idea: **polymorphic deserialization**, where the serialized data itself names the CLR types to instantiate. Microsoft is unusually direct about this. Its own security guide for `BinaryFormatter` says the type "is dangerous and is ***not*** recommended for data processing", that applications "should stop using `BinaryFormatter` as soon as possible, even if they believe the data they're processing to be trustworthy", and that it "is insecure and can't be made secure". The same guide lists `SoapFormatter`, `LosFormatter`, `NetDataContractSerializer` and `ObjectStateFormatter` as "dangerous alternatives" that "all perform unrestricted polymorphic deserialization and are dangerous, just like `BinaryFormatter`", and names `XmlSerializer`, `DataContractSerializer` and `System.Text.Json` as the safe in-box options.

| Family | Representative sinks | Worst outcome |
| --- | --- | --- |
| Binary/SOAP serialization | `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer` | RCE via gadget chain |
| Web Forms state | `LosFormatter`, `ObjectStateFormatter`, `__VIEWSTATE` | RCE via forged state |
| Type-resolving JSON | Json.NET `TypeNameHandling`, `JavaScriptSerializer` + `SimpleTypeResolver` | RCE via `$type` gadget |
| Typed XML with attacker-chosen type | `XmlSerializer(Type.GetType(input))`, `DataContractSerializer`, `XamlReader.Parse` | RCE via `ObjectDataProvider` |
| Tabular deserialization | `DataSet.ReadXml`, `DataTable.ReadXml` | RCE (CVE-2020-1147) |
| Process execution | `Process.Start`, `ProcessStartInfo.Arguments` | Command execution |
| XML parsing | `XmlDocument`, `XmlTextReader`, `XmlReaderSettings` on legacy frameworks | XXE, SSRF, file read |
| Runtime code/expression evaluation | `RazorEngine`, `RazorLight`, Roslyn `CSharpScript`, `DataTable.Compute`, dynamic LINQ | RCE or expression injection |
| Data access | `SqlCommand` with concatenated text | SQL injection |
| Path handling | `Path.Combine`, `Server.MapPath`, `File.*` | Arbitrary file read/write |

Version context matters more here than in most stacks. **Starting with .NET 9, the in-box `BinaryFormatter` implementation throws exceptions on use, even with the settings that previously enabled it, and those settings were removed.** On .NET Framework it remains fully functional. A finding therefore has to name the target framework before it can name an impact.

---

## How It Works

### The dangerous formatter family

```csharp
// VULNERABLE — an attacker-supplied blob is deserialized into arbitrary CLR types
public ActionResult Restore(string state)
{
    var bytes = Convert.FromBase64String(state);
    using var ms = new MemoryStream(bytes);
    var formatter = new BinaryFormatter();          // SYSLIB0011 obsolete since .NET 5
    var session = (SessionState)formatter.Deserialize(ms);
    return View(session);
}
```

Casting the result to a concrete type after the fact provides **no protection whatsoever**: the gadget chain has already executed inside `Deserialize`, long before the cast is evaluated. This is the single most common misunderstanding in .NET code review, and it applies equally to `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter` and `ObjectStateFormatter`.

```csharp
// SECURE — a fixed contract, no type information on the wire, explicit validation
public ActionResult Restore(string state)
{
    var json = Encoding.UTF8.GetString(Convert.FromBase64String(state));
    var session = JsonSerializer.Deserialize<SessionState>(json, new JsonSerializerOptions
    {
        // System.Text.Json does not resolve types from the payload at all
        PropertyNameCaseInsensitive = false,
        AllowTrailingCommas = false
    });
    if (session is null || !session.IsValid()) return BadRequest();
    return View(session);
}
```

A `SerializationBinder` is often proposed as a mitigation. Microsoft's guidance rejects it: utilising features such as a custom `SerializationBinder` "might be insufficient to properly mitigate these risks", and .NET "does not commit to publishing patches" against bypasses. Treat a binder as a speed bump you should still report.

#### Case study: bypassing production `SerializationBinder` allow-lists (Markus Wulftange, 2022)

Microsoft's warning above is not theoretical. `ObjectReader.Bind(string, string)` — `BinaryFormatter`'s internal type resolver — calls the custom binder's `BindToType()` first, but if that method returns `null` instead of throwing, the formatter silently falls back to its own `ObjectReader.FastBindToType(string, string)`, which resolves the type anyway with **no validation at all**. The exploitation goal is therefore not to defeat the binder's logic, but to make the *binder* fail to resolve a type name that the *runtime fallback* still resolves — a parsing or resolution **differential** between the two code paths. .NET's type-name grammar helps here: whitespace between tokens is ignored, type names may start with a period, assembly names are case-insensitive and may be (even improperly) quoted, and well-known framework assemblies often resolve from only a `PublicKeyToken` attribute.

- **DevExpress — CVE-2022-28684.** `DXSerializationBinder.BindToType` checks the assembly/type-name pair against an `UnsafeTypes` deny-list and a `KnownTypes` allow-list, both string-based. Naming `mscorlib` / a full AQN for `System.Data.DataSet` slips the first check (the deny-list stores only bare full names) and passes the second (`mscorlib` + a `System.` prefix matches a known range). A secondary re-validation step re-splits any embedded assembly-qualified type name it detects and re-checks the pieces — defeated by appending a bogus custom attribute containing a stray `]` (e.g. `, x=]`), which sends the parser down a branch that returns `false` without extracting anything, so the second check never runs. `BindToType` then returns `null` for a type it genuinely can't resolve from that string, and `FastBindToType` resolves the untouched AQN correctly — the `DataSet` gadget (see below) runs unchecked.
- **Microsoft Exchange — CVE-2022-23277.** `ChainedSerializationBinder` (used by `ExchangeBinaryFormatterFactory`) resolves the type *first* via a different algorithm — `Type.GetType()` plus a scan of already-loaded assemblies — and only runs its allow/deny-list check (`ValidateTypeToDeserialize`) if that resolution succeeds. Because this resolution algorithm differs from `FastBindToType`'s, the same name-splitting trick makes it return `null`, so the allow-list check is skipped entirely while the formatter's own fallback still succeeds. This follows earlier binder-bypass work on Exchange by @frycos (CVE-2022-21969).
- **Gadget.** Both cases reuse `ysoserial.net`'s `DataSet` gadget (see below), patched to emit the crafted assembly/type-name strings directly via a custom `ISerializable.GetObjectData` rather than the tool's default `info.SetType(...)` call; `DataSet` with `RemotingFormat` set to binary is what turns the resolved type into remote code execution.
- **The review question this answers.** When a `SerializationBinder` is present, do not stop at "is there an allow-list" — trace every path through `BindToType()` (including any exception-swallowing wrapper) and ask whether *any* of them can return `null` and hand control back to the default binder. If yes, the allow-list is decorative.

### Type-resolving JSON

Json.NET is safe by default and dangerous by configuration. The switch is `TypeNameHandling`:

```csharp
// VULNERABLE — the payload chooses the type
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
var obj = JsonConvert.DeserializeObject<Order>(request.Body, settings);
```

```json
{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework",
 "MethodName":"Start",
 "MethodParameters":{"$type":"System.Collections.ArrayList, mscorlib",
                     "$values":["cmd","/c calc.exe"]},
 "ObjectInstance":{"$type":"System.Diagnostics.Process, System"}}
```

`TypeNameHandling.Auto` and `.Objects` are equally exploitable when any deserialized member is typed as `object`, `dynamic`, or a base class. `JavaScriptSerializer` becomes the same sink the moment it is constructed with a `SimpleTypeResolver`. The fix is to remove the setting, or — where polymorphism is a genuine requirement — supply a `SerializationBinder` that maps a *closed allow-list* of discriminator strings to types, or use `System.Text.Json` polymorphism attributes (`[JsonDerivedType]`, .NET 7+) which are declared on the model rather than read from the payload.

### `ObjectDataProvider` and the XAML gadget surface

`ObjectDataProvider` (in `System.Windows.Data`, `PresentationFramework.dll`) exists so XAML can construct an object and invoke one of its methods to obtain data. That is precisely the primitive a deserialization gadget needs: name a type, set properties, call a method with parameters. It is the reason a serializer that would otherwise look harmless becomes RCE once the *root type* is attacker-controlled.

```csharp
// VULNERABLE — XmlSerializer is safe only when the type is fixed at compile time
var t = Type.GetType(Request["type"]);          // attacker names the type
var ser = new XmlSerializer(t);
var obj = ser.Deserialize(Request.InputStream);
```

```csharp
// SECURE — the type is a compile-time constant; the payload cannot change it
var ser = new XmlSerializer(typeof(PurchaseOrder));
var order = (PurchaseOrder)ser.Deserialize(Request.InputStream);
```

The same gadget reaches `XamlReader.Parse`, `XamlReader.Load` and `ResourceDictionary` loading, all of which instantiate whatever the markup names:

```xml
<!-- VULNERABLE input to XamlReader.Parse: markup names the type and invokes the method -->
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                    xmlns:s="clr-namespace:System;assembly=mscorlib"
                    xmlns:d="clr-namespace:System.Diagnostics;assembly=System"
                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
  <ObjectDataProvider x:Key="x" ObjectType="{x:Type d:Process}" MethodName="Start">
    <ObjectDataProvider.MethodParameters>
      <s:String>cmd</s:String>
      <s:String>/c calc.exe</s:String>
    </ObjectDataProvider.MethodParameters>
  </ObjectDataProvider>
</ResourceDictionary>
```

`ExpandedWrapper` (from `System.Data.Services`) is the companion type that lets a gadget smuggle `ObjectDataProvider` through serializers that demand a generic wrapper. Both names are worth adding to your grep list purely because their appearance in application source is almost never legitimate.

`ysoserial.net` is the reference generator for these payloads. **It is not installed in this environment** — build it from the project's own repository on a Windows or Wine host when you need a chain, and consult the project documentation for the current formatter and gadget names rather than relying on remembered command lines.

### `DataSet` and `DataTable`

`DataSet.ReadXml` and `DataTable.ReadXml` reconstruct typed columns from XML and can be driven into instantiating arbitrary types. **CVE-2020-1147** covers this — "A remote code execution vulnerability exists in .NET Framework, Microsoft SharePoint, and Visual Studio when the software fails to check the source markup of XML file input", published 14 July 2020, CVSS v3.1 base 7.8 (`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`), affecting .NET Framework 2.0 through 4.8, .NET Core 2.1 and 3.1, several SharePoint releases and Visual Studio 2017/2019. Any `ReadXml` on request data is a finding even on a patched host, because the patched behaviour depends on the application not having opted back in.

### Process execution

```csharp
// VULNERABLE — Arguments is a single string; the value is spliced into it
var psi = new ProcessStartInfo("ping.exe", $"-n 1 {Request["host"]}");
Process.Start(psi);
```

A .NET-specific nuance that a careful report gets right: `UseShellExecute` does **not** mean a command shell. Microsoft's documentation states that "the word 'shell' in this context (`UseShellExecute`) refers to a graphical shell (similar to the Windows shell) rather than command shells (for example, `bash` or `sh`)". Its default "is `false` (or `true` on .NET Framework apps)". So on .NET Framework, `Process.Start` with `UseShellExecute` left alone can launch documents and registered file types through ShellExecute — dangerous in its own way — while classic `; id` command chaining requires that the invoked binary actually be `cmd.exe` or `/bin/sh`. The commonest real path to injection is therefore either an explicit `cmd.exe /c` invocation, or argument injection through the concatenated `Arguments` string.

```csharp
// SECURE — ArgumentList quotes each element for the platform; validate anyway
var psi = new ProcessStartInfo("ping.exe") { UseShellExecute = false, RedirectStandardOutput = true };
if (!Regex.IsMatch(host, @"^[A-Za-z0-9.-]{1,253}$")) throw new ArgumentException(nameof(host));
psi.ArgumentList.Add("-n");
psi.ArgumentList.Add("1");
psi.ArgumentList.Add(host);
using var p = Process.Start(psi);
```

### XML parser defaults

Defaults moved, so the finding depends on the target framework. Per OWASP's XXE prevention guidance, .NET Framework **4.5.2 and later** is safe by default for these parsers — `XmlDocument`'s internal `XmlResolver` is `null` by default, and `XmlTextReader`'s internal `XmlResolver` is likewise `null`. Before that, `XmlDocument` required `XmlResolver` to be set to `null` explicitly; `XmlTextReader` on 4.0–4.5.1 needed `DtdProcessing = DtdProcessing.Prohibit`, because "the default is Parse"; and pre-4.0 code needed `ProhibitDtd = true`.

```csharp
// VULNERABLE on legacy .NET Framework — DTD processing enabled, resolver present
var doc = new XmlDocument();
doc.XmlResolver = new XmlUrlResolver();      // explicit re-enable is a finding on ANY version
doc.LoadXml(userSuppliedXml);
```

```csharp
// SECURE — no DTDs, no external resolution, regardless of framework version
var settings = new XmlReaderSettings
{
    DtdProcessing = DtdProcessing.Prohibit,
    XmlResolver  = null,
    MaxCharactersFromEntities = 1024
};
using var reader = XmlReader.Create(new StringReader(userSuppliedXml), settings);
var doc = new XmlDocument { XmlResolver = null };
doc.Load(reader);
```

Grep for any *explicit* assignment of `XmlUrlResolver` or `DtdProcessing.Parse`; on a modern framework that assignment is the whole vulnerability. See [[XML-eXternal-entity(XXE)-Injection]].

### Razor and expression evaluation

ASP.NET Core Razor views are compiled from files at build time, so classic template injection is rare in a stock MVC application. The risk lives in the packages that add *runtime* compilation:

```csharp
// VULNERABLE — RazorEngine/RazorLight compiling a template built from input is RCE, not XSS
string html = Engine.Razor.RunCompile(userSuppliedTemplate, "key", null, model);
```

Roslyn scripting (`CSharpScript.EvaluateAsync`) is the same class of sink with no template wrapper at all. Two lower-severity but frequently missed evaluators: `DataTable.Compute(expression, filter)` and `DataView.RowFilter`, which parse an expression grammar that reaches column data — expression injection rather than RCE, but enough for authorization bypass and data disclosure; and dynamic LINQ (`System.Linq.Dynamic.Core`) `Where("...")` built from a request string, which has historically permitted reaching arbitrary types. `@Html.Raw(model.Field)` is the XSS sink to note in the same pass.

### ViewState

Web Forms serialises page state with `LosFormatter` — a wrapper over `ObjectStateFormatter` — and protects it with an HMAC keyed by the site's `machineKey`. Review points in source: any `web.config` or `machine.config` containing literal `validationKey`/`decryptionKey` values (especially values copied from documentation or shared across environments), any page or configuration setting `EnableViewStateMac="false"`, and any code that calls `LosFormatter.Deserialize` or `ObjectStateFormatter.Deserialize` on data it did not itself produce. `__VIEWSTATEGENERATOR` on the rendered page is public and feeds the MAC purpose string, so key secrecy is the entire control. [[ASP-NET-ViewState-Attacks]] carries the full attack path.

### Data access and path handling

`SqlCommand` with an interpolated or concatenated command text is the ordinary SQL injection sink; parameters (`cmd.Parameters.AddWithValue`, better `Add` with an explicit `SqlDbType`) are the fix, and ORM string overloads such as `FromSqlRaw` reintroduce it. For paths, note a .NET-specific trap: **`Path.Combine` resets when a later segment is rooted** — per Microsoft's documentation, if one of the subsequent paths is an absolute path, the combine operation restarts from that absolute path and discards everything before it. `Path.Combine(webroot, Request["file"])` with `file=C:\Windows\win.ini` therefore escapes the root without a single `..`.

```csharp
// SECURE — resolve to a full path, then prove containment
var root = Path.GetFullPath(webroot) + Path.DirectorySeparatorChar;
var full = Path.GetFullPath(Path.Combine(root, name));
if (!full.StartsWith(root, StringComparison.Ordinal)) return Forbid();
```

---

## Finding It

Fingerprint the project before grepping; the target framework decides which findings are live.

```bash
# 1. Framework and dependencies
rg -n "<TargetFramework(s)?>" --glob '*.csproj'
rg -n "<PackageReference" --glob '*.csproj' | sort -u
cat packages.config 2>/dev/null           # legacy .NET Framework projects
rg -n "Newtonsoft.Json|RazorEngine|RazorLight|System.Linq.Dynamic|Microsoft.CodeAnalysis.CSharp.Scripting" --glob '*.csproj' --glob 'packages.config'
```

```bash
# 2. The dangerous formatters
rg -n "BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|JavaScriptSerializer"
rg -n "TypeNameHandling|SimpleTypeResolver|JsonSerializerSettings"
rg -n "ObjectDataProvider|ExpandedWrapper|XamlReader\.(Parse|Load)|ResourceDictionary"
rg -n "DataSet|DataTable" -g '*.cs' | rg -n "ReadXml"

# 3. Type resolution driven by input
rg -n "Type\.GetType\(|Assembly\.Load|Activator\.CreateInstance\(" -A2 | rg -n "Request|input|param"

# 4. Process execution
rg -n "Process\.Start|ProcessStartInfo|UseShellExecute|cmd\.exe|/bin/sh"

# 5. XML
rg -n "XmlDocument|XmlTextReader|XmlReaderSettings|XmlUrlResolver|DtdProcessing"

# 6. Evaluation, SQL and paths
rg -n "RunCompile|CSharpScript|\.Compute\(|RowFilter|Html\.Raw"
rg -n 'new SqlCommand\(.*\+|new SqlCommand\(\$"|FromSqlRaw|ExecuteSqlRaw'
rg -n "Path\.Combine|Server\.MapPath|File\.(ReadAll|WriteAll|Open)"

# 7. Configuration
rg -n "machineKey|validationKey|decryptionKey|EnableViewStateMac|customErrors|debug=" --glob '*.config'
```

Where you have only compiled assemblies and no source, decompile first — ILSpy (cross-platform, `ilspycmd`) or dnSpyEx will recover readable C# from the DLLs in `bin/`, and the same grep list then applies to the decompiled output. `web.config` is frequently more productive than any `.cs` file: it holds connection strings, machine keys, `customErrors` mode and the `debug` flag.

Triage exactly as elsewhere: keep only sinks whose arguments are not literals, then trace backwards with [[Source-to-Sink-Taint-Tracing]]. Model binding in ASP.NET hides a lot of sources — see [[Framework-Specific-Review]] for where request data actually enters an MVC controller.

---

## Exploitation

A representative Web Forms chain, each link proved separately:

1. **Recover the key.** A source-code leak, an exposed `web.config`, a backup file, or a default key copied from documentation yields `validationKey` and, if encryption is on, `decryptionKey`. Grep the repository *and its git history* — see [[Git-History-Secret-Mining]].
2. **Collect the public ingredients.** Fetch the target page and copy `__VIEWSTATEGENERATOR` verbatim from the HTML; note the configured `validationAlg`.
3. **Generate the payload.** Produce a `LosFormatter`-serialized gadget chain with `ysoserial.net`, signed with the recovered key and the page's generator value. The tool is not installed here; follow the project's own documentation for current flags.
4. **Deliver and confirm.** POST the forged `__VIEWSTATE` to the page. Confirm with a benign, non-destructive command first — an outbound DNS lookup to a collaborator host proves execution without changing state. See [[Burp-Collaborator]].
5. **Script it.** One parameterised, idempotent script from unauthenticated to proof-of-execution against a freshly reset instance.

For the JSON path, the chain is shorter: locate a `TypeNameHandling` setting, submit a `$type` payload naming `ObjectDataProvider`, and confirm out-of-band. For `DataSet.ReadXml`, submit the crafted XML to whatever import endpoint calls it. In every case the deliverable is the same — a repeatable script, plus a benign proof that does not require dropping a shell.

---

## Impact

| Sink | Typical impact | Severity driver |
| --- | --- | --- |
| `BinaryFormatter` / `SoapFormatter` / `NetDataContractSerializer` | RCE as the worker process identity | Target framework (.NET 9 throws); reachability |
| `LosFormatter` / `ObjectStateFormatter` / ViewState | RCE via forged state | Whether `machineKey` is secret and MAC enabled |
| Json.NET `TypeNameHandling`, `JavaScriptSerializer` + resolver | RCE via `$type` gadget | Whether a gadget assembly is loaded (`PresentationFramework`) |
| `XmlSerializer`/`DataContractSerializer` with attacker-chosen type | RCE via `ObjectDataProvider` | Whether the root type is fixed at compile time |
| `DataSet`/`DataTable.ReadXml` | RCE (CVE-2020-1147) | Patch level and opt-in switches |
| `Process.Start` with concatenated `Arguments` | Command or argument injection | Whether the invoked binary is a shell |
| Legacy `XmlDocument`/`XmlTextReader`, or explicit `XmlUrlResolver` | XXE — file read, SSRF, DoS | Framework version; explicit re-enable |
| Runtime Razor / Roslyn scripting | RCE | Whether the template text is built from input |
| `DataTable.Compute` / `RowFilter` / dynamic LINQ | Expression injection, data disclosure | Column exposure |
| Concatenated `SqlCommand` / `FromSqlRaw` | SQL injection | Database account privileges |
| `Path.Combine` with a rooted user segment | Arbitrary file read/write | Whether the sink writes |

On IIS the practical ceiling is the application-pool identity; on Kestrel in a container it is the container's service account. Read the deployment configuration before assigning a severity.

---

## Detection

- **Serialization telemetry.** On .NET 5 through 8, `BinaryFormatter` use is gated by opt-in switches (`EnableUnsafeBinaryFormatterSerialization` in `runtimeconfig.json`, or the `System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization` AppContext switch). Their presence is itself the alert: audit build outputs for either. On .NET 9 and later the in-box implementation throws, so any `PlatformNotSupportedException` from that namespace is a code path that would have been exploitable.
- **Unexpected child processes.** A web worker (`w3wp.exe`, or `dotnet` under Kestrel) spawning `cmd.exe`, `powershell.exe` or `sh` is the highest-signal detection for a completed chain. Sysmon Event ID 1 with a parent-process filter, or ETW/EDR process-creation events, catch it regardless of which sink was used.
- **Compilation artefacts.** Runtime Razor and Roslyn scripting write temporary assemblies. Unexpected `.dll` files appearing under the ASP.NET temporary files directory, or `csc.exe` spawned by the worker, indicate template or script compilation the application does not normally perform.
- **ViewState anomalies.** ASP.NET logs MAC validation failures; a burst of them is someone probing a key. Conversely a *successful* postback carrying an unusually large `__VIEWSTATE` from a client that never received one is worth alerting on. Instrument at the WAF: `__VIEWSTATE` length far above the page's typical size.
- **`$type` in request bodies.** JSON bodies containing a `$type` member are almost never legitimate unless the application deliberately uses polymorphic serialization. Log them.
- **XML with a DOCTYPE.** Requests whose XML body contains `<!DOCTYPE` or `<!ENTITY` should be logged and, in most applications, rejected outright at the edge.
- **Configuration drift.** Alert on any deployed `web.config` where `EnableViewStateMac="false"`, `customErrors mode="Off"`, or `compilation debug="true"` — each turns a partial finding into a complete one.

---

## Remediation

- **Stop using the dangerous formatters.** Follow Microsoft's `BinaryFormatter` migration guidance and move to `System.Text.Json`, `XmlSerializer` or `DataContractSerializer` with a fixed root type. Do not rely on a `SerializationBinder`; Microsoft explicitly states it may be insufficient.
- **Never let the payload choose the type.** Remove `TypeNameHandling` and `SimpleTypeResolver`. Where polymorphism is genuinely needed, declare it on the model (`[JsonDerivedType]`, .NET 7+) or map a closed allow-list of discriminator strings to types in code.
- **Fix the root type at compile time.** `new XmlSerializer(typeof(Concrete))`, never `Type.GetType(userInput)`. Remove `XamlReader.Parse` from any path that touches request data.
- **Replace `ReadXml` on untrusted input** with a schema-validated, strongly typed parse, and keep the platform patched for CVE-2020-1147.
- **Build process arguments as a list.** `ProcessStartInfo.ArgumentList` with `UseShellExecute = false`, an allow-list regex on every user-derived element, and no `cmd.exe /c` wrapper.
- **Configure XML parsers explicitly** rather than trusting defaults: `DtdProcessing = DtdProcessing.Prohibit`, `XmlResolver = null`, and an entity-expansion cap. This is correct on every framework version and removes the version question from the review.
- **Keep Razor compilation at build time.** If a runtime template engine is unavoidable, compile only templates that ship with the application and pass user data as model properties.
- **Protect ViewState properly.** Leave `EnableViewStateMac` at its default of `true`, generate a unique `machineKey` per application and per environment, never commit keys to source control, set `ViewStateUserKey` to a per-session value to bind state to a session, and rotate any key that has ever appeared in a repository.
- **Parameterise every query** and prefer LINQ or parameterised `FromSqlInterpolated` over `FromSqlRaw`.
- **Prove path containment** with `Path.GetFullPath` plus a `StartsWith` check on the canonicalised root, because `Path.Combine` alone does not confine anything.
- **Run least-privileged.** A dedicated application-pool identity or container service account, write access only where genuinely required, and restricted egress. None of this fixes a sink, but it decides what an exploited sink is worth.

---

## References

- [Microsoft Learn — Deserialization risks in use of BinaryFormatter and related types](https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide)
- [Microsoft Learn — BinaryFormatter migration guide](https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-migration-guide/)
- [Microsoft Learn — `ProcessStartInfo.UseShellExecute`](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.processstartinfo.useshellexecute)
- [Microsoft Learn — `Path.Combine`](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine)
- [NVD — CVE-2020-1147 (.NET Framework / SharePoint / Visual Studio RCE)](https://nvd.nist.gov/vuln/detail/CVE-2020-1147)
- [OWASP — XML External Entity Prevention Cheat Sheet (.NET section)](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [OWASP — Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [Json.NET documentation — TypeNameHandling](https://www.newtonsoft.com/json/help/html/SerializeTypeNameHandling.htm)
- [ILSpy — .NET decompiler project](https://github.com/icsharpcode/ILSpy)
- Markus Wulftange, *Bypassing .NET Serialization Binders*, Code White, 8 June 2022 — CVE-2022-28684 (DevExpress) and CVE-2022-23277 (Microsoft Exchange). <https://codewhitesec.blogspot.com/2022/06/bypassing-dotnet-serialization-binders.html>
- [NVD — CVE-2022-28684](https://nvd.nist.gov/vuln/detail/CVE-2022-28684); [CVE-2022-23277](https://nvd.nist.gov/vuln/detail/CVE-2022-23277)

---

## Related

- [[Source-Code-Review-Methodology]] — the review workflow this taxonomy plugs into.
- [[Source-to-Sink-Taint-Tracing]] — proving that request data reaches one of these sinks.
- [[PHP-Sink-Taxonomy]] — the equivalent sink list for PHP codebases.
- [[Java-Sink-Taxonomy]] — the equivalent sink list for JVM codebases, including the gadget-chain parallels.
- [[Node-JS-Sink-Taxonomy]] — the equivalent sink list for Node.js codebases.
- [[Python-Sink-Taxonomy]] — the equivalent sink list for Python codebases.
- [[Framework-Specific-Review]] — where ASP.NET declares authorization and binds request data to models.
- [[ASP-NET-ViewState-Attacks]] — the full attack path for forged `__VIEWSTATE`.
- [[Insecure-Deserialization-Chains]] — how gadget chains are constructed and confirmed.
- [[ysoserial]] — the payload generator family, including the .NET port.
- [[XML-eXternal-entity(XXE)-Injection]] — exploiting the XML parser defaults described above.
- [[Git-History-Secret-Mining]] — recovering machine keys and connection strings from repository history.
- [[Burp-Collaborator]] — the out-of-band channel that proves execution benignly.
- [[Dependency-and-SCA-Review]] — catching vulnerable NuGet packages without reading code.
