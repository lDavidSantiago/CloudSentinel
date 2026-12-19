# Design: approval-fixer

> Status: planned, not built.

## Overview
```
Agent ──propose_fix──► PendingActions (pending)            Dashboard: Approve / Fix / Block / Undo
                                                                   │ POST {finding_id | action_id} + secret
                                                                   ▼
                                                             fix Lambda (only role with AWS write access)
                                          look up finding in Findings ──► validate ──► apply ──► audit + status
```

## Code (planned)
| File | Role |
|---|---|
| `lambdas/fix/handler.py` | Auth, input check, dispatch by finding `type`, response. |
| `lambdas/fix/fixes.py` | One function per type: apply and undo. |
| `lambdas/fix/validate.py` | Pure: IP rules, honeypot tag, status checks. |
| `iam/fix-policy.json` | Minimal write policy, checked by the IAM review hook. |
| `infra/fix.yaml` | Lambda, role, Function URL, imports from `cloudsentinel-data`. |

## Decisions
- **Look up, never trust**: the client sends only an ID; the resource comes from DynamoDB.
- **Reversible only**: anything else is `manual` and refused here.
- **Atomic NACL numbers** from `Counters.nacl_rules.next_rule_number`.

## Testing
`tests/test_fix.py` with `moto`: each fix and its undo, every rejection in Requirement 3, audit fields, and the policy shape.
