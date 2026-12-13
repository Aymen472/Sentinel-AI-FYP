# Prefix parity run: copy a valid prefix of the growing Friday download (read-only), run official CICFlowMeter offline,
# then parity v2 limited to the prefix time window. Logs to parity\prefix_run.log.
param([long]$MaxBytes = 1950000000, [string]$Tag = "prefix")
$ErrorActionPreference = "Continue"  # PS 5.1: native stderr + Stop would abort the run
$py = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
$par = "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\parity"
$d = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\data\cicids2017_pcap"
$pfx = "$d\Friday-WorkingHours.$Tag.pcap"
$out = "$par\java_cfm_out_friday_$Tag"
$log = "$par\${Tag}_run.log"
function Log($m) { "$(Get-Date -Format s) $m" | Out-File -Append -Encoding utf8 $log }
Log "start"
$cr = (Get-ChildItem $d -Filter *.crdownload | Sort-Object Length -Descending | Select-Object -First 1).FullName
Log "source $cr"
& $py -I "$par\pcap_prefix.py" $cr $pfx --max-bytes $MaxBytes 2>&1 | % { "$_" } | Out-File -Append -Encoding utf8 $log
New-Item -ItemType Directory -Force $out | Out-Null
Log "java start"
cmd /c "docker run --rm --network none -e JAVA_TOOL_OPTIONS=-Xmx5g -v ""${pfx}:/in/Friday-WorkingHours.$Tag.pcap:ro"" -v ""${out}:/out"" sentinel-cicflowmeter:98a5eba /in/Friday-WorkingHours.$Tag.pcap /out 2>&1" | Select-String 'is done|Packet stats|Exception|Error' | Out-File -Append -Encoding utf8 $log
Log "java done"
$env:PARITY_PREFIX_JSON = "$pfx.json"
& $py "$par\java_cicflowmeter_parity_v2.py" "$out\Friday-WorkingHours.$Tag.pcap_Flow.csv" "$par\java_cicflowmeter_parity_v2_$Tag.json" 2>&1 | % { "$_" } | Select-String -NotMatch 'tensorflow|oneDNN|cpu_feature|WARNING|rebuild' | Out-File -Append -Encoding utf8 $log
Log "PARITY_DONE"

