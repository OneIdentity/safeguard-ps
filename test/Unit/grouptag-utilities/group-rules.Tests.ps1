# Copyright (c) 2026 One Identity LLC. All rights reserved.
#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

Describe 'Dynamic group rules' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\UnitTestHelpers.psm1')
        Get-SgPsUnitImportPath grouptag-utilities | ForEach-Object { Import-Module $_ }
    }

    It 'round trips <Text> with a typed predicate' -TestCases @(
        @{ Text = "[Disabled eq true]"; Attribute = 'Disabled'; Comparison = 'IsTrue'; Value = $null }
        @{ Text = "[Disabled eq false]"; Attribute = 'Disabled'; Comparison = 'IsFalse'; Value = $null }
        @{ Text = "[Name eq 'true']"; Attribute = 'Name'; Comparison = 'EqualTo'; Value = 'true' }
        @{ Text = "[Name ne '']"; Attribute = 'Name'; Comparison = 'NotEqualTo'; Value = '' }
        @{ Text = "[Name contains 'x] (y)']"; Attribute = 'Name'; Comparison = 'Contains'; Value = 'x] (y)' }
        @{ Text = "[Name notcontains 'abc']"; Attribute = 'Name'; Comparison = 'DoesNotContain'; Value = 'abc' }
        @{ Text = "[Name startswith 'abc']"; Attribute = 'Name'; Comparison = 'StartsWith'; Value = 'abc' }
        @{ Text = "[Name endswith 'abc']"; Attribute = 'Name'; Comparison = 'EndsWith'; Value = 'abc' }
        @{ Text = "[Name match '^svc-.*$']"; Attribute = 'Name'; Comparison = 'RegexCompare'; Value = '^svc-.*$' }
    ) {
        $rule = Convert-StringToRule "($Text)" asset
        $rule.RuleConditionGroup.Children.Count | Should -Be 1
        $condition = $rule.RuleConditionGroup.Children[0].TaggingGroupingCondition
        $condition.ObjectAttribute | Should -BeExactly $Attribute
        $condition.CompareType | Should -BeExactly $Comparison
        $condition.CompareValue | Should -BeExactly $Value
        Convert-RuleToString $rule asset | Should -BeExactly "($Text)"
    }

    It 'preserves distinct joins in nested groups' {
        $text = "([Name contains 'svc'] and ([AssetName eq 'host'] or [Disabled eq false]))"
        $rule = Convert-StringToRule $text account
        $rule.RuleConditionGroup.LogicalJoinType | Should -Be 'And'
        $nested = $rule.RuleConditionGroup.Children[1].TaggingGroupingConditionGroup
        $nested.LogicalJoinType | Should -Be 'Or'
        $nested.Children.TaggingGroupingCondition.ObjectAttribute | Should -Be @('AssetName', 'Disabled')
        Convert-RuleToString $rule account | Should -BeExactly $text
    }

    It 'rejects malformed or inapplicable conditions: <Text>' -TestCases @(
        @{ Text = "[Name eq 'x']"; Message = '*surrounded by parentheses*' }
        @{ Text = "([Name eq 'x])"; Message = '*Unterminated quote*' }
        @{ Text = '([Name eq unquoted])'; Message = '*not properly quoted*' }
        @{ Text = "([Name unknown 'x'])"; Message = '*Unrecognized comparison type*' }
    ) {
        { Convert-StringToRule $Text asset } | Should -Throw $Message
    }

    It 'rejects account-only fields in asset rules' {
        { Convert-StringToRule "([AssetName eq 'host'])" asset } |
            Should -Throw -ExpectedMessage '*AssetName*' -ErrorId 'ParameterArgumentValidationError*'
    }
}
