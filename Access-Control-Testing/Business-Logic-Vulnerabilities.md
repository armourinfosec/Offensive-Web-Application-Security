# Business Logic Vulnerabilities

> [!info] This topic is covered in the Business Logic module
> Business-logic flaws are a category in their own right, not a subtype of access control, and this course treats them in **[[Business-Logic-and-Race-Conditions/Readme|Business Logic and Race Conditions]]**. Start with **[[Business-Logic-Flaw-Taxonomy]]** for the full model.
>
> This note remains as a signpost because it is linked from across the course. It orients you and hands off; it is not the reference.

Business-logic vulnerabilities arise when an application's intended workflows and rules can be abused by using legitimate functionality in unintended ways. They are application-specific, largely invisible to automated scanners, and found by reasoning about what the application is *for* rather than by testing what it is *made of*.

---

## Why this note is not the reference

The distinction matters when you are deciding which module to read:

| | Access control | Business logic |
| --- | --- | --- |
| The question | *May this principal do this to that?* | *Should this sequence of legitimate actions be possible at all?* |
| The failure | An authorisation check is missing, late, or resting on attacker-controlled input | The rules were modelled incompletely; every check present passes |
| Found by | Replaying requests across identities | Reasoning about the process, then testing edges and order |

They overlap — [[Multi-step-process-with-no-access-control-on-one-step]] is genuinely both, which is why it lives in this module — but most logic flaws involve no authorisation failure whatsoever. A coupon redeemed twice, a negative quantity, a workflow entered in the wrong order: nothing in those is an access-control defect, and looking for one will not find them.

---

## Where to go

**Start here:**

- [[Business-Logic-Flaw-Taxonomy]] — the classification the rest of the module hangs off: trust-boundary errors, flow-order errors, numeric errors and timing errors.

**Then the specific shapes:**

- [[Flow-Order-Bypass]] — skipping or reordering required steps.
- [[Numeric-and-Currency-Abuse]] — negative quantities, rounding, overflow and currency handling.
- [[Coupon-and-Discount-Stacking]] — reusing and combining single-use entitlements.
- [[Client-Enforced-Constraint-Bypass]] — rules implemented only in the front end.
- [[Trust-Boundary-Confusion]] — treating attacker-controlled data as internal.
- [[Mass-Action-Abuse]] — features working exactly as designed, at a scale nobody intended.

**Timing as a logic flaw:**

- [[Race-Conditions-and-TOCTOU]] — the check-versus-use model.
- [[Limit-Overrun-Races]] — "only once" and "at most N" defeated by concurrency.
- [[Single-Packet-Attack]] — the delivery technique that makes narrow windows reproducible.

**Applied practice:**

- [[Lab-Business-Logic-Negative-Quantity]] — a worked lab.
- [[Business-Logic-Assessment]] — the capstone mini-project.

---

## Related

- [[Business-Logic-Flaw-Taxonomy]] — the canonical treatment this note points to.
- [[Multi-step-process-with-no-access-control-on-one-step]] — the flaw that genuinely belongs to both modules.
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — this module's model, and how it differs from logic flaws.
- [[User-role-can-be-modified-in-user-profile]] — trusting client-supplied state, an access-control flaw often mistaken for a logic flaw.
