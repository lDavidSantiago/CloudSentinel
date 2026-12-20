"""Monthly cost of forgotten resources in us-east-1 (On-Demand, Linux). Pure logic, no boto3.

Static table: the Pricing API (pricing:GetProducts) is not available in every account, and a
rough monthly number is enough to show "money wasted". Sources (USD, us-east-1):
- EC2 On-Demand Linux hourly prices: https://aws.amazon.com/ec2/pricing/on-demand/
- EBS GB-month prices: https://aws.amazon.com/ebs/pricing/ (gp3 0.08, gp2 0.10, io1/io2 0.125,
  st1 0.045, sc1 0.015). Provisioned IOPS/throughput are not included.
- Public IPv4 address: 0.005 per hour (https://aws.amazon.com/vpc/pricing/).
Unknown types return None, so the dashboard never shows an invented number.
"""

from decimal import ROUND_HALF_UP, Decimal

HOURS_PER_MONTH = Decimal("730")
_CENT = Decimal("0.01")

EC2_HOURLY = {
    "t2.nano": Decimal("0.0058"),
    "t2.micro": Decimal("0.0116"),
    "t2.small": Decimal("0.023"),
    "t2.medium": Decimal("0.0464"),
    "t2.large": Decimal("0.0928"),
    "t3.nano": Decimal("0.0052"),
    "t3.micro": Decimal("0.0104"),
    "t3.small": Decimal("0.0208"),
    "t3.medium": Decimal("0.0416"),
    "t3.large": Decimal("0.0832"),
    "t3.xlarge": Decimal("0.1664"),
    "t3a.micro": Decimal("0.0094"),
    "t3a.small": Decimal("0.0188"),
    "t3a.medium": Decimal("0.0376"),
    "t3a.large": Decimal("0.0752"),
    "t4g.nano": Decimal("0.0042"),
    "t4g.micro": Decimal("0.0084"),
    "t4g.small": Decimal("0.0168"),
    "t4g.medium": Decimal("0.0336"),
    "t4g.large": Decimal("0.0672"),
    "m5.large": Decimal("0.096"),
    "m5.xlarge": Decimal("0.192"),
    "m6i.large": Decimal("0.096"),
    "m7i.large": Decimal("0.1008"),
    "c5.large": Decimal("0.085"),
    "c6i.large": Decimal("0.085"),
    "r5.large": Decimal("0.126"),
}

EBS_GB_MONTH = {
    "gp3": Decimal("0.08"),
    "gp2": Decimal("0.10"),
    "io1": Decimal("0.125"),
    "io2": Decimal("0.125"),
    "st1": Decimal("0.045"),
    "sc1": Decimal("0.015"),
    "standard": Decimal("0.05"),
}

PUBLIC_IPV4_HOURLY = Decimal("0.005")


def _round(value: Decimal) -> Decimal:
    return value.quantize(_CENT, rounding=ROUND_HALF_UP)


def ec2_monthly(instance_type: str) -> Decimal | None:
    hourly = EC2_HOURLY.get(instance_type)
    return None if hourly is None else _round(hourly * HOURS_PER_MONTH)


def ebs_monthly(volume_type: str, size_gb) -> Decimal | None:
    per_gb = EBS_GB_MONTH.get(volume_type)
    if per_gb is None or size_gb is None:
        return None
    return _round(per_gb * Decimal(str(size_gb)))


def public_ipv4_monthly() -> Decimal:
    return _round(PUBLIC_IPV4_HOURLY * HOURS_PER_MONTH)
