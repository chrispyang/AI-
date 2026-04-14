param(
    [int]$RefreshInterval = 3,
    [int]$MaxAlerts = 10
)

$BaseURL = "http://192.168.179.1:8000"
$lastAlertCount = 0
$lastEventCount = 0
$seenAlertIds = @()

Write-Host "================================================" -ForegroundColor Cyan
Write-Host "  Kellect E2E Detection - Real-time Alerts" -ForegroundColor Yellow
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""

while ($true) {
    try {
        # Get collector status
        $collectorStatus = Invoke-WebRequest -Uri "$BaseURL/api/collector/status/" `
            -UseBasicParsing -ErrorAction SilentlyContinue | ConvertFrom-Json

        if ($collectorStatus.success) {
            $eventCount = $collectorStatus.data.event_count
            $isRunning = $collectorStatus.data.is_running
            
            if ($isRunning) {
                Write-Host "Status: RUNNING | Events: $eventCount | Uptime: $($collectorStatus.data.elapsed_seconds)s" -ForegroundColor Green
            } else {
                Write-Host "Status: STOPPED" -ForegroundColor Yellow
            }
        }

        # Get alerts list
        $uri = "$BaseURL/api/alerts/?page_size=50"
        $alertsResponse = Invoke-WebRequest -Uri $uri `
            -UseBasicParsing -ErrorAction SilentlyContinue | ConvertFrom-Json

        if ($alertsResponse.success) {
            $alerts = $alertsResponse.data.alerts
            $totalAlerts = $alertsResponse.data.total

            if ($null -ne $alerts -and $alerts.Count -gt $lastAlertCount) {
                Write-Host ""
                Write-Host "[NEW ALERTS DETECTED]" -ForegroundColor Red
                Write-Host "================================================" -ForegroundColor Red
            }

            # Display only new alerts
            if ($null -ne $alerts) {
                foreach ($alert in $alerts) {
                    if ($alert.alert_id -notin $seenAlertIds) {
                        $seenAlertIds += $alert.alert_id
                        
                        Write-Host ""
                        Write-Host "[ALERT]" -ForegroundColor Yellow
                        Write-Host "  Threat Type: $($alert.threat_type)" -ForegroundColor Magenta
                        Write-Host "  Severity: $($alert.severity)" -ForegroundColor Red
                        Write-Host "  Confidence: $('{0:P}' -f $alert.confidence)"
                        Write-Host "  Labels: $($alert.matched_labels -join ', ')"
                        Write-Host "  Rules: $($alert.matched_rules -join ', ')"
                        
                        # Raw event info
                        if ($null -ne $alert.log_event) {
                            Write-Host ""
                            Write-Host "  [EVENT DETAILS]" -ForegroundColor Cyan
                            Write-Host "    Type: $($alert.log_event.event_type)"
                            Write-Host "    Host: $($alert.log_event.hostname)"
                            Write-Host "    User: $($alert.log_event.user)"
                            Write-Host "    Process: $($alert.log_event.process_name)"
                            Write-Host "    Parent: $($alert.log_event.ppname)"
                            if ($alert.log_event.command) {
                                Write-Host "    Command: $($alert.log_event.command)"
                            }
                            if ($alert.log_event.file_path) {
                                Write-Host "    File: $($alert.log_event.file_path)"
                            }
                            Write-Host "    Time: $($alert.log_event.event_timestamp)"
                        }

                        # Alert description
                        Write-Host ""
                        Write-Host "  [DESCRIPTION]" -ForegroundColor Cyan
                        Write-Host "    $($alert.description)"

                        # LLM Analysis
                        if ($null -ne $alert.ai_analysis) {
                            Write-Host ""
                            Write-Host "  [LLM ANALYSIS]" -ForegroundColor Green
                            
                            if ($alert.ai_analysis.llm_threat_analysis) {
                                Write-Host "    Threat Assessment:" -ForegroundColor Green
                                $llmAnalysis = $alert.ai_analysis.llm_threat_analysis
                                $llmAnalysis -split "`n" | ForEach-Object {
                                    if ($_ -ne "") {
                                        Write-Host "      $_"
                                    }
                                }
                            }
                            
                            if ($alert.ai_analysis.llm_response_plan) {
                                Write-Host ""
                                Write-Host "    Response Plan:" -ForegroundColor Green
                                $responsePlan = $alert.ai_analysis.llm_response_plan
                                $responsePlan -split "`n" | ForEach-Object {
                                    if ($_ -ne "") {
                                        Write-Host "      $_"
                                    }
                                }
                            }
                        } else {
                            Write-Host ""
                            Write-Host "  [LLM Analysis pending...]" -ForegroundColor Yellow
                        }

                        Write-Host ""
                        Write-Host "================================================" -ForegroundColor Red
                    }
                }
            }

            if ($null -eq $alerts -or $alerts.Count -eq 0) {
                Write-Host "No alerts yet..." -ForegroundColor Gray
            } else {
                Write-Host ""
                Write-Host "Total Alerts: $totalAlerts" -ForegroundColor Cyan
            }

            $lastAlertCount = if ($null -ne $alerts) { $alerts.Count } else { 0 }
        }

        Write-Host ""
        Write-Host "Refresh in $RefreshInterval seconds..." -ForegroundColor Gray
        Start-Sleep -Seconds $RefreshInterval

    } catch {
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        Start-Sleep -Seconds 5
    }
}
