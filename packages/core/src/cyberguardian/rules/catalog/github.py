"""GitHub repository security checks."""

from __future__ import annotations

from cyberguardian.contracts.checks import CheckRef
from cyberguardian.contracts.enums import Severity
from cyberguardian.rules._build import make

S = Severity
GH_SEC = "https://docs.github.com/en/code-security"
GH_BP = "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches"
GH_INJ = f"{GH_SEC}/guides/security-hardening-for-github-actions#using-third-party-actions"
GH_KEEP = f"{GH_SEC}/dependabot/working-with-dependabot/keeping-your-dependencies-updated-automatically"
OWASP_SECRETS = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"

CHECKS: list[CheckRef] = [
    make(
        "gh.dependencies.manifests",
        "github",
        "Dependency manifests are present",
        "dependencies",
        S.INFORMATIONAL,
        "Dependency manifests (package-lock.json, requirements.txt, poetry.lock, …) are required to audit "
        "dependencies for known vulnerabilities.",
        "Commit a lockfile (package-lock.json, poetry.lock, uv.lock, …) next to the manifest so builds are "
        "reproducible and vulnerabilities can be matched to exact versions.",
        references=[GH_KEEP],
        tags=["dependencies"],
    ),
    make(
        "gh.dependencies.lockfiles",
        "github",
        "Lockfiles are committed",
        "dependencies",
        S.LOW,
        "Without a lockfile, dependency versions are resolved at install time and cannot be audited or "
        "reproduced reliably.",
        "Commit the lockfile produced by your package manager and configure CI to install with "
        "`npm ci`, `pip sync`, `poetry install --lock` or equivalent.",
        warning_severity=S.INFORMATIONAL,
        references=[GH_KEEP],
        tags=["dependencies"],
    ),
    make(
        "gh.dependencies.vulnerabilities",
        "github",
        "Known vulnerabilities in dependencies",
        "dependencies",
        S.HIGH,
        "Dependency versions are matched against the OSV.dev advisory database (GitHub, PyPI, npm and "
        "ecosystem advisories). Only package names and versions are sent; no source code leaves the machine.",
        "Upgrade the listed packages to the fixed versions. Enable Dependabot or a similar tool to keep "
        "dependencies updated automatically.",
        warning_severity=S.MEDIUM,
        references=["https://osv.dev/", GH_KEEP],
        tags=["dependencies", "vulnerabilities"],
    ),
    make(
        "gh.dependencies.freshness",
        "github",
        "Dependency files are actively maintained",
        "dependencies",
        S.LOW,
        "Dependency files that have not changed for a long time indicate that updates are not being applied.",
        "Schedule regular dependency updates (Dependabot version updates, Renovate, or manual monthly reviews).",
        warning_severity=S.INFORMATIONAL,
        references=[GH_KEEP],
        tags=["dependencies", "maintenance"],
    ),
    make(
        "gh.secrets.exposed",
        "github",
        "Secrets committed to the repository",
        "secrets",
        S.CRITICAL,
        "Source files are scanned locally with pattern rules for API keys, cloud credentials, private keys "
        "and generic high-entropy assignments. Only the rule name, file and line are reported; the secret "
        "itself is never stored or sent to AI providers.",
        "Revoke and rotate the exposed secret immediately, then remove it from the repository history "
        "(git filter-repo / BFG). Use a secret manager and enable GitHub secret scanning.",
        warning_severity=S.HIGH,
        references=[f"{GH_SEC}/secret-scanning", OWASP_SECRETS],
        tags=["secrets"],
    ),
    make(
        "gh.actions.unsafe_checkout",
        "github",
        "Unsafe checkout in privileged workflow",
        "actions",
        S.CRITICAL,
        "A workflow triggered by `pull_request_target` (or another privileged event) that checks out and "
        "runs code from the pull request head lets any fork execute code with access to repository secrets.",
        "Do not check out PR code in `pull_request_target` workflows. If you must, never run build steps or "
        "expose secrets in the same job; use an intermediate artifact pattern instead.",
        references=[f"{GH_SEC}/guides/security-hardening-for-github-actions#pull_request_target-events"],
        tags=["actions", "supply-chain"],
    ),
    make(
        "gh.actions.script_injection",
        "github",
        "Expression injection in workflow scripts",
        "actions",
        S.HIGH,
        "Interpolating `${{ github.event.* }}` values directly into `run:` scripts lets an attacker inject "
        "shell commands through issue titles, branch names or commit messages.",
        "Pass untrusted input through environment variables (`env:`) instead of inline expressions, or quote "
        "and validate it explicitly.",
        references=[
            f"{GH_SEC}/guides/security-hardening-for-github-actions#using-an-intermediate-environment-variable"
        ],
        tags=["actions", "injection"],
    ),
    make(
        "gh.actions.excessive_permissions",
        "github",
        "Overly broad workflow permissions",
        "actions",
        S.MEDIUM,
        "Workflows should request the minimum token permissions they need instead of inheriting write-all access.",
        "Set `permissions:` (workflow-level or job-level) to the minimum required, and restrict the "
        "repository default under Settings → Actions → General → Workflow permissions.",
        warning_severity=S.LOW,
        references=[f"{GH_SEC}/guides/security-hardening-for-github-actions#using-permissions"],
        tags=["actions", "least-privilege"],
    ),
    make(
        "gh.actions.unpinned_actions",
        "github",
        "Third-party actions are not pinned to a commit",
        "actions",
        S.LOW,
        "Actions referenced by a mutable tag (`@v4`) can be hijacked if the tag is moved. Pinning to a "
        "full commit SHA prevents supply-chain attacks.",
        "Pin third-party actions to full commit SHAs and update them through Dependabot, e.g. "
        "`uses: actions/checkout@d23441a… # v6`.",
        warning_severity=S.INFORMATIONAL,
        references=[GH_INJ, "https://deps.dev/"],
        tags=["actions", "supply-chain"],
    ),
    make(
        "gh.actions.secrets_in_privileged_context",
        "github",
        "Secrets exposed to privileged-event workflows",
        "actions",
        S.HIGH,
        "Workflows that run on `pull_request_target`, `issue_comment` or `workflow_run` have access to "
        "secrets while being reachable by outside contributors.",
        "Avoid using secrets in workflows triggered by untrusted events; split privileged and untrusted "
        "steps into separate jobs with an artifact hand-off.",
        references=[f"{GH_SEC}/guides/security-hardening-for-github-actions#pull_request_target-events"],
        tags=["actions", "secrets"],
    ),
    make(
        "gh.branch_protection.required_reviews",
        "github",
        "Branch protection: required reviews",
        "branch_protection",
        S.HIGH,
        "The default branch should require at least one approving review before changes are merged.",
        "Protect the default branch (Settings → Branches) with required pull-request reviews and require "
        "review from code owners for critical code.",
        warning_severity=S.MEDIUM,
        references=[GH_BP],
        tags=["branch_protection"],
    ),
    make(
        "gh.branch_protection.status_checks",
        "github",
        "Branch protection: required status checks",
        "branch_protection",
        S.MEDIUM,
        "Requiring CI to pass before merging prevents untested or failing changes from landing on the default branch.",
        "Require status checks (lint, tests, security scans) in the branch protection rule and keep branches "
        "up to date before merging.",
        warning_severity=S.LOW,
        references=[GH_BP],
        tags=["branch_protection"],
    ),
    make(
        "gh.branch_protection.enforce_admins",
        "github",
        "Branch protection: administrators are bound",
        "branch_protection",
        S.LOW,
        "If administrators are not bound by branch protection rules, anyone with admin rights can bypass "
        "reviews and push directly.",
        "Enable **Do not allow bypassing the above settings** on protected branches.",
        warning_severity=S.INFORMATIONAL,
        references=[GH_BP],
        tags=["branch_protection"],
    ),
    make(
        "gh.repo.security_policy",
        "github",
        "Security policy (SECURITY.md)",
        "repository",
        S.LOW,
        "A SECURITY.md file tells researchers how to report vulnerabilities responsibly.",
        "Add a `SECURITY.md` file describing supported versions and a private reporting channel.",
        warning_severity=S.INFORMATIONAL,
        references=[
            "https://docs.github.com/en/code-security/getting-started/adding-a-security-policy-to-your-repository"
        ],
        tags=["repository", "disclosure"],
    ),
    make(
        "gh.repo.dependabot",
        "github",
        "Dependabot configuration",
        "repository",
        S.MEDIUM,
        "Dependabot version updates and security updates keep dependencies patched automatically.",
        "Add `.github/dependabot.yml` and enable Dependabot alerts and security updates in repository settings.",
        warning_severity=S.LOW,
        references=[
            "https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuration-options-for-the-dependabot.yml-file"
        ],
        tags=["repository", "dependencies"],
    ),
    make(
        "gh.repo.codeowners",
        "github",
        "CODEOWNERS",
        "repository",
        S.LOW,
        "A CODEOWNERS file routes reviews for sensitive code to the people responsible for it.",
        "Add `.github/CODEOWNERS` mapping critical paths to their owners.",
        warning_severity=S.INFORMATIONAL,
        references=[
            "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners"
        ],
        tags=["repository"],
    ),
    make(
        "gh.repo.secret_scanning",
        "github",
        "Secret scanning and push protection",
        "repository",
        S.MEDIUM,
        "GitHub secret scanning detects credentials in commits and push protection blocks them before they "
        "are pushed. Requires administration rights to read; otherwise the check is skipped.",
        "Enable secret scanning and push protection under Settings → Code security.",
        warning_severity=S.LOW,
        references=[f"{GH_SEC}/secret-scanning/introduction/about-secret-scanning"],
        tags=["repository", "secrets"],
    ),
    make(
        "gh.code.shell_injection",
        "github",
        "Shell command built from variables",
        "code",
        S.HIGH,
        "Pattern: a shell is spawned (`shell=True`, `exec(`, backticks) with interpolated variables, which "
        "enables command injection if any variable is attacker-controlled. Pattern-based; review manually.",
        "Avoid invoking a shell. Pass arguments as a list and validate/allow-list any user-controlled input.",
        warning_severity=S.MEDIUM,
        references=["https://owasp.org/www-community/attacks/Command_Injection"],
        tags=["code", "injection"],
    ),
    make(
        "gh.code.dangerous_functions",
        "github",
        "Dangerous deserialisation or dynamic execution",
        "code",
        S.MEDIUM,
        "Pattern: `eval`, `exec`, `pickle.loads`, `yaml.load` without SafeLoader or `child_process.exec`. "
        "These are dangerous when the input is untrusted. Pattern-based; review manually.",
        "Use safe alternatives (`ast.literal_eval`, `json.loads`, `yaml.safe_load`) and never deserialise "
        "untrusted data with pickle.",
        warning_severity=S.LOW,
        references=["https://owasp.org/www-community/attacks/Code_Injection"],
        tags=["code", "injection"],
    ),
    make(
        "gh.code.insecure_tls",
        "github",
        "TLS verification disabled",
        "code",
        S.HIGH,
        "Pattern: `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0` or `rejectUnauthorized: false` disables "
        "certificate validation, enabling man-in-the-middle attacks.",
        "Remove the override and fix the underlying trust-store problem (install the CA bundle).",
        references=["https://owasp.org/www-community/controls/Transport_Layer_Protection_Cheat_Sheet"],
        tags=["code", "tls"],
    ),
    make(
        "gh.code.hardcoded_credentials",
        "github",
        "Hard-coded credentials in source",
        "code",
        S.HIGH,
        "Pattern: literal strings assigned to variables named `password`, `api_key`, `secret`, `token`. "
        "Generic pattern with medium confidence; confirm manually.",
        "Load credentials from environment variables or a secret manager and rotate anything already committed.",
        warning_severity=S.MEDIUM,
        references=[OWASP_SECRETS],
        tags=["code", "secrets"],
    ),
    make(
        "gh.code.weak_cryptography",
        "github",
        "Weak cryptographic primitives",
        "code",
        S.LOW,
        "Pattern: MD5 or SHA-1 used, or `Math.random()` for security purposes. These may be legitimate for "
        "non-security checksums; review manually.",
        "Use SHA-256 or better for integrity and a cryptographically secure RNG for secrets. Hash passwords "
        "with Argon2id, scrypt or bcrypt.",
        warning_severity=S.INFORMATIONAL,
        references=["https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"],
        tags=["code", "cryptography"],
    ),
    make(
        "gh.code.sql_interpolation",
        "github",
        "SQL built with string formatting",
        "code",
        S.HIGH,
        "Pattern: SQL query strings built with f-strings, `%` or `+` concatenation and passed to an "
        "`execute`-like call, enabling SQL injection when input is untrusted. Pattern-based.",
        "Use parameterised queries / prepared statements instead of string concatenation.",
        warning_severity=S.MEDIUM,
        references=["https://owasp.org/www-community/attacks/SQL_Injection"],
        tags=["code", "injection"],
    ),
    make(
        "gh.code.debug_enabled",
        "github",
        "Debug mode enabled in committed configuration",
        "code",
        S.MEDIUM,
        "Pattern: `DEBUG = True` (Django) or similar debug flags in committed settings expose stack traces "
        "and internal details if deployed.",
        "Load debug flags from environment variables and default them to off.",
        warning_severity=S.LOW,
        references=["https://docs.djangoproject.com/en/stable/ref/settings/#debug"],
        tags=["code", "configuration"],
    ),
]
