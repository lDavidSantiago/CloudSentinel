---
name: add-server-check
description: How to add a read-only check to the server menu (SSM document Guardian-ReadOnlyChecks). Use it when the agent needs to query something new on the server.
---

# Add a server check

The agent never writes commands: it picks from a menu. To add a button to the menu:

1. **The command must be read-only** (versions, configuration, ports, lists). Nothing that installs, deletes, restarts or downloads.
2. Edit `ssm/Guardian-ReadOnlyChecks.yaml`:
   - Add the name to `parameters.check.allowedValues`.
   - Add the branch in the `case`, with limited output (`head -50`).
3. **Update the document in AWS:** `aws ssm update-document --name Guardian-ReadOnlyChecks --content file://ssm/Guardian-ReadOnlyChecks.yaml --document-format YAML --document-version '$LATEST'` and then set it as the default version.
4. Add the same name to the `enum` of the `check_server` tool and to the `ALLOWED` set in `lambdas/investigate/tools/check_server.py`.
5. **Don't change IAM**: the permission is already limited to the document and the instance.
6. Test from CloudShell with `aws ssm send-command ... --parameters check=<name>`.
