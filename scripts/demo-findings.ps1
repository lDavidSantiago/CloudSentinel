# Guardian demo: plant harmless misconfigurations so the Findings table has more to show.
#
# - 4 security groups with SSH open in different ways: the DEPLOYED scanner finds them on its own.
# - 1 RDP security group, 1 unattached EBS volume, 1 unused Elastic IP: real resources, but the deployed
#   scanner cannot detect these types yet, so this script also writes their finding rows to DynamoDB.
#
# Nothing is attached to an instance (the open groups expose nothing). Everything is tagged
# guardian:demo=true and removed by scripts\demo-cleanup.ps1. Cost: about $0.01 per hour (the Elastic IP).
# Run from any folder:  powershell -ExecutionPolicy Bypass -File scripts\demo-findings.ps1

$ErrorActionPreference = "Stop"
$region = "us-east-1"
$honeypot = "i-04652808b7a48bd47"   # only used to pick the same VPC and zone; it is NOT modified

function Invoke-Aws { $out = & aws.exe @args --region $region; if ($LASTEXITCODE -ne 0) { throw "aws $($args -join ' ') failed" }; $out }

$table = Invoke-Aws cloudformation describe-stacks --stack-name cloudsentinel-data `
  --query "Stacks[0].Outputs[?OutputKey=='FindingsTableName'].OutputValue" --output text
$vpc = Invoke-Aws ec2 describe-instances --instance-ids $honeypot --query "Reservations[0].Instances[0].VpcId" --output text
$zone = Invoke-Aws ec2 describe-instances --instance-ids $honeypot --query "Reservations[0].Instances[0].Placement.AvailabilityZone" --output text
Write-Host "Findings table: $table   VPC: $vpc   zone: $zone"

function New-DemoSg([string]$name, [string]$permission) {
  $id = Invoke-Aws ec2 create-security-group --group-name $name --description "Guardian demo ($name)" --vpc-id $vpc `
    --tag-specifications "ResourceType=security-group,Tags=[{Key=guardian:demo,Value=true},{Key=Name,Value=$name}]" `
    --query GroupId --output text
  Invoke-Aws ec2 authorize-security-group-ingress --group-id $id --ip-permissions $permission | Out-Null
  Write-Host "  security group $name -> $id"
  $id
}

# DynamoDB attribute helpers (typed JSON)
function S($v) { @{ S = [string]$v } }
function M([hashtable]$h) { $m = @{}; foreach ($k in $h.Keys) { $m[$k] = S $h[$k] }; @{ M = $m } }

function Put-Finding($type, $resource, $name, $severity, $action, $cost, [hashtable]$evidence, $summary, $risk, $fix) {
  $now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  $costAttr = @{ NULL = $true }
  if ($null -ne $cost) { $costAttr = @{ N = [string]$cost } }
  $item = @{
    finding_id = S "$type#$resource"; source = S "scan"; type = S $type; resource = S $resource
    resource_name = S $name; severity = S $severity; action = S $action; status = S "open"
    monthly_cost = $costAttr; evidence = (M $evidence)
    explanation = @{ M = @{ summary = (S $summary); risk = (S $risk); fix_steps = (S $fix) } }
    created_at = S $now; updated_at = S $now; fixed_at = @{ NULL = $true }; approved_by = @{ NULL = $true }
    demo = @{ BOOL = $true }
  }
  $file = Join-Path $env:TEMP "guardian-demo-item.json"
  [IO.File]::WriteAllText($file, ($item | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding $false))
  Invoke-Aws dynamodb put-item --table-name $table --item "file://$file" | Out-Null
  Remove-Item $file
  Write-Host "  finding $type#$resource written"
}

Write-Host "`n1) Security groups the deployed scanner detects (sg_open_ssh):"
New-DemoSg "demo-ssh-ipv4"    "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]" | Out-Null
New-DemoSg "demo-ssh-ipv6"    "IpProtocol=tcp,FromPort=22,ToPort=22,Ipv6Ranges=[{CidrIpv6=::/0}]" | Out-Null
New-DemoSg "demo-all-traffic" "IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]" | Out-Null
New-DemoSg "demo-port-range"  "IpProtocol=tcp,FromPort=20,ToPort=30,IpRanges=[{CidrIp=0.0.0.0/0}]" | Out-Null

Write-Host "`n2) Real resources + their finding rows:"
$rdp = New-DemoSg "demo-rdp" "IpProtocol=tcp,FromPort=3389,ToPort=3389,IpRanges=[{CidrIp=0.0.0.0/0}]"
Put-Finding "sg_open_rdp" $rdp "demo-rdp" "high" "fix" $null @{ port = "3389"; cidr = "0.0.0.0/0" } `
  "Remote Desktop (port 3389) is open to the whole internet on demo-rdp." `
  "Anyone can try to log in to Windows servers that use this group." `
  "Remove the 0.0.0.0/0 rule for port 3389, or allow only your own IP."

$vol = Invoke-Aws ec2 create-volume --size 1 --volume-type gp3 --availability-zone $zone `
  --tag-specifications "ResourceType=volume,Tags=[{Key=guardian:demo,Value=true},{Key=Name,Value=demo-unattached}]" `
  --query VolumeId --output text
Write-Host "  volume demo-unattached -> $vol"
Put-Finding "ebs_unattached" $vol "demo-unattached" "cost" "manual" "0.08" @{ size_gb = "1"; volume_type = "gp3" } `
  "This 1 GB disk is not attached to any server." `
  "You pay for storage nobody uses." `
  "Take a snapshot if you need the data, then delete the volume in the EC2 console."

$eip = Invoke-Aws ec2 allocate-address --domain vpc `
  --tag-specifications "ResourceType=elastic-ip,Tags=[{Key=guardian:demo,Value=true},{Key=Name,Value=demo-unused-ip}]" `
  --query "[AllocationId,PublicIp]" --output text
$allocId, $publicIp = $eip -split "\s+"
Write-Host "  elastic IP demo-unused-ip -> $publicIp ($allocId)"
Put-Finding "eip_unused" $allocId "demo-unused-ip" "cost" "manual" "3.60" @{ public_ip = $publicIp } `
  "The public IP $publicIp is reserved but not used by any server." `
  "AWS charges for public IPs that are not attached." `
  "Release the Elastic IP in the EC2 console if nobody needs it."

Write-Host "`nDone. Now run a scan (dashboard Scan button, or ask the agent) to pick up the 4 SSH groups."
Write-Host "Remove everything afterwards with: powershell -ExecutionPolicy Bypass -File scripts\demo-cleanup.ps1"
