# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Copy-ScheduleToDto' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Get-SgPsUnitImportPath schedules | ForEach-Object { Import-Module $_ }
    }

    It 'copies weekly options including midnight, leaving unrelated properties intact' {
        $dto = @{ Name = 'Nightly'; RepeatDayOfMonth = 15; StartHour = 8; StartMinute = 30 }
        $schedule = @{
            TimeZoneId = 'UTC'; ScheduleType = 'Weekly'; RepeatInterval = 2
            TimeOfDayType = 'Specific'; RepeatDaysOfWeek = @('Monday', 'Friday')
            StartHour = 0; StartMinute = 0
        }
        $result = Copy-ScheduleToDto $schedule $dto
        $result.Name | Should -Be 'Nightly'
        $result.TimeZoneId | Should -Be 'UTC'
        $result.ScheduleType | Should -Be 'Weekly'
        $result.RepeatInterval | Should -Be 2
        $result.TimeOfDayType | Should -Be 'Specific'
        $result.RepeatDaysOfWeek | Should -Be @('Monday', 'Friday')
        $result.StartHour | Should -Be 0
        $result.StartMinute | Should -Be 0
        $result.RepeatDayOfMonth | Should -Be 15
    }

    It 'copies monthly recurrence without overwriting an omitted start time' {
        $schedule = @{
            TimeZoneId = 'UTC'; ScheduleType = 'Monthly'; RepeatInterval = 1; TimeOfDayType = 'Specific'
            RepeatMonthlyScheduleType = 'DayOfWeek'; RepeatWeekOfMonth = 'Last'; RepeatDayOfWeek = 'Friday'
        }
        $result = Copy-ScheduleToDto $schedule @{ StartHour = 13; StartMinute = 15 }
        $result.RepeatMonthlyScheduleType | Should -Be 'DayOfWeek'
        $result.RepeatWeekOfMonth | Should -Be 'Last'
        $result.RepeatDayOfWeek | Should -Be 'Friday'
        $result.StartHour | Should -Be 13
        $result.StartMinute | Should -Be 15
    }

    It 'copies the specified day for a monthly calendar-date schedule' {
        $schedule = @{
            TimeZoneId = 'UTC'; ScheduleType = 'Monthly'; RepeatInterval = 3; TimeOfDayType = 'Specific'
            RepeatMonthlyScheduleType = 'DayOfMonth'; RepeatDayOfMonth = 31
        }
        $result = Copy-ScheduleToDto $schedule @{}
        $result.RepeatMonthlyScheduleType | Should -Be 'DayOfMonth'
        $result.RepeatDayOfMonth | Should -Be 31
    }
}
