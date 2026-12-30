"""Alert names an outbound notice may carry by name.

The rule files are not part of the installed package, so the names are listed here and
``tests/test_eventcore_notify.py`` keeps the list equal to ``operations/monitoring/rules``.
A name is only exported if it also passes ``redact.check_text`` (names that spell a tracker
or chat service, such as the Orca* rules, are sent as ``unlisted``). Any other alert is
``unlisted`` too; the receiver reads the details on the host by event id.
"""

from __future__ import annotations

RULE_ALERTS = frozenset(
    {
        "AppRestartLoop",
        "AppRestartProbeFailing",
        "AppRestartProbeStale",
        "ContainerCPUChronic",
        "ContainerCPUHeavyUnlimited",
        "ContainerCPUSaturated",
        "ContainerDown",
        "ContainerUnhealthy",
        "HardshellAIDailyBudgetShort",
        "HardshellAIMonthlyBudgetExhausted",
        "HardshellAIUnavailable",
        "HardshellActionableCase",
        "HardshellAutoSyncAborting",
        "HardshellCoverageGapsGrowing",
        "HardshellDeltaBaselineMissing",
        "HardshellDiscordNotifyFailing",
        "HardshellEventNotifyFailing",
        "HardshellExecutorWheelDrift",
        "HardshellFeedGaps",
        "HardshellNewCriticalFindings",
        "HardshellNewHighEPSS",
        "HardshellNewKEV",
        "HardshellScanStale",
        "HardshellScheduleStale",
        "HardshellScannerFailed",
        "HardshellSharedStale",
        "HardshellWatchStale",
        "HighErrorRate",
        "HighMemoryUsage",
        "HostHealthDockerUnreadable",
        "HostHealthListenerDataMissing",
        "HostHealthPushStale",
        "HostHealthStageTimingOut",
        "HostMemoryAvailableLow",
        "HostOOMKill",
        "HostRebooted",
        "HostRootDiskHigh",
        "HostUnexpectedReboot",
        "OrcaServerCgroupUnreadable",
        "OrcaServerMemoryNearHigh",
        "OrcaServerMemoryNearLimit",
        "OrcaServerMemoryThrottled",
        "OrcaServerOOMKill",
        "OrcaServerTasksLimitHit",
        "OrcaServerTasksNearLimit",
        "OrcaSessionReaperCloseFailures",
        "OrcaSessionReaperStale",
        "OrcaSessionsHigh",
        "PublicListenerNew",
        "PublicListenerUnexpected",
        "ScrapeTargetDown",
        "SlowAPIResponses",
        "SystemdUnitInactive",
    }
)
