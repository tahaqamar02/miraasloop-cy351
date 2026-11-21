# Loan workflow and non-negotiable rules

| From | Operation | Who can perform it | To | Guard / required evidence |
|---|---|---|---|---|
| (new) | Save request | Organiser | DRAFT | Date range is valid; artifact exists |
| DRAFT | Submit | Request owner (organiser) | SUBMITTED | Exhibition plan attached |
| SUBMITTED | Owner consent | Artifact lender | LENDER_CONSENTED | Lender is not the organiser; reservation not conflicting |
| LENDER_CONSENTED | Record clearance | Conservator | CONDITION_CLEARED | Pre-loan check + evidence recorded |
| CONDITION_CLEARED | Final approval | Archive officer | APPROVED | Officer checks dates and audit summary |
| APPROVED | Confirm pickup | Archive officer | CHECKED_OUT | One-time pickup code valid, linked to loan and unused |
| CHECKED_OUT | Start return | Organiser | RETURN_PENDING | Return note/photo captured |
| RETURN_PENDING | Verify & close | Conservator + archive officer | CLOSED | Post-return condition checked and signed off |

Rejection/on-hold can happen at defined decision stages with a reason. `CLOSED` is immutable in the basic scope.

**Invariants to test:** no self-approval by organiser; no overlapping active loans for same artifact; no checkout before both condition clearance and officer approval; one-use token; no closing without return evidence; no read/update of another person's private request; logs record who acted, when and on which record.

**Complexity:** date collision and state transition checks must be applied transactionally; a UI-only rule will not protect the REST API. Additional status changes must not sidestep the approval history.
