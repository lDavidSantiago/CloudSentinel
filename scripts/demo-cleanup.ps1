# Removes everything scripts\demo-findings.ps1 created: only resources tagged guardian:demo=true
# and the finding rows that point at them. Nothing else is touched.
# Run:  powershell -ExecutionPolicy Bypass -File scripts\demo-cleanup.ps1

$ErrorActionPreference = "Stop"
$region = "us-east-1"
$demo = "Name=tag:guardian:demo,Values=true"

function Invoke-Aws { $out = & aws.exe @args --region $region; if ($LASTEXITCODE -ne 0) { throw "aws $($args -join ' ') failed" }; $out }

$table = Invoke-Aws cloudformation describe-stacks --stack-name cloudsentinel-data `
  --query "Stacks[0].Outputs[?OutputKey=='FindingsTableName'].OutputValue" --output text

function Remove-Finding([string]$id) {
  $file = Join-Path $env:TEMP "guardian-demo-key.json"
  [IO.File]::WriteAllText($file, (@{ finding_id = @{ S = $id } } | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
  Invoke-Aws dynamodb delete-item --table-name $table --key "file://$file" | Out-Null
  Remove-Item $file
  Write-Host "  finding $id deleted"
}

foreach ($sg in ((Invoke-Aws ec2 describe-security-groups --filters $demo --query "SecurityGroups[].GroupId" --output text) -split "\s+" | Where-Object { $_ })) {
  Remove-Finding "sg_open_ssh#$sg"
  Remove-Finding "sg_open_rdp#$sg"
  Invoke-Aws ec2 delete-security-group --group-id $sg | Out-Null
  Write-Host "  security group $sg deleted"
}

foreach ($vol in ((Invoke-Aws ec2 describe-volumes --filters $demo --query "Volumes[].VolumeId" --output text) -split "\s+" | Where-Object { $_ })) {
  Remove-Finding "ebs_unattached#$vol"
  Invoke-Aws ec2 delete-volume --volume-id $vol | Out-Null
  Write-Host "  volume $vol deleted"
}

foreach ($alloc in ((Invoke-Aws ec2 describe-addresses --filters $demo --query "Addresses[].AllocationId" --output text) -split "\s+" | Where-Object { $_ })) {
  Remove-Finding "eip_unused#$alloc"
  Invoke-Aws ec2 release-address --allocation-id $alloc | Out-Null
  Write-Host "  elastic IP $alloc released"
}

Write-Host "`nDemo resources and their findings are gone."
