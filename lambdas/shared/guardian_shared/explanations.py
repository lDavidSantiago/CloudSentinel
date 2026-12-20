"""Default plain-English explanation per finding type. Pure data, no boto3.

Written only when a finding has no explanation yet (if_not_exists), so the AI explainer
can replace it later. security.md: manual actions must come with explained steps.
"""

DEFAULT_EXPLANATIONS = {
    "sg_open_ssh": {
        "summary": "SSH (port 22) is open to the whole internet.",
        "risk": "Bots try passwords on port 22 all day. A weak password or an old SSH version lets them in.",
        "fix_steps": "Remove the rule for port 22 from 0.0.0.0/0 and allow only your own IP, or use SSM Session Manager.",
    },
    "sg_open_rdp": {
        "summary": "Remote Desktop (port 3389) is open to the whole internet.",
        "risk": "RDP is one of the most attacked ports. Ransomware groups use it to get into Windows servers.",
        "fix_steps": "Remove the rule for port 3389 from 0.0.0.0/0 and allow only your own IP, or use a VPN.",
    },
    "s3_public": {
        "summary": "This S3 bucket can be read by anyone on the internet.",
        "risk": "Anything inside (backups, user files, keys) can be downloaded by strangers.",
        "fix_steps": "Turn on Block Public Access for the bucket. If a website needs it, serve it through CloudFront.",
    },
    "root_no_mfa": {
        "summary": "The root user of the account has no MFA.",
        "risk": "Root can do anything, including deleting the account. A leaked password is enough to take it.",
        "fix_steps": "Sign in as root, open IAM > Security credentials, and add an MFA device (an authenticator app works).",
    },
    "old_access_key": {
        "summary": "An access key has not been changed in a long time.",
        "risk": "Old keys end up in laptops, scripts and git history. If one leaks, it works until you turn it off.",
        "fix_steps": "Create a new key, update the apps that use it, then deactivate the old one. Prefer IAM roles.",
    },
    "ec2_idle": {
        "summary": "This server used almost no CPU in the last 24 hours.",
        "risk": "You pay for it every hour even if nobody uses it.",
        "fix_steps": "If nobody needs it, stop it. Stopping keeps the disk, so you can start it again later.",
    },
    "ebs_unattached": {
        "summary": "This disk is not attached to any server.",
        "risk": "You pay for its storage every month, and old disks often hold forgotten data.",
        "fix_steps": "Check that nobody needs it, create a snapshot if you want a backup, then delete the volume in the EC2 console.",
    },
    "eip_unused": {
        "summary": "This public IP address is reserved but not used by any server.",
        "risk": "AWS charges for every public IPv4 address, used or not.",
        "fix_steps": "If you do not need this IP, release it in EC2 > Elastic IPs. A released IP cannot be recovered.",
    },
}


def default_explanation(finding_type: str) -> dict | None:
    explanation = DEFAULT_EXPLANATIONS.get(finding_type)
    return dict(explanation) if explanation else None
