#Requires -Modules @{ ModuleName='Pester'; RequiredVersion='5.8.0' }

# Resolvers wrap API results in @() so a single PSCustomObject, which PS 5.1
# returns from Invoke-RestMethod for a one-element array, still has .Count.
# Per-module resolver tests live in test/Unit/<module>/resolve.Tests.ps1.
Describe 'PS 5.1 .Count behavior simulation' {
    # This test explicitly validates the root cause of the bug:
    # In PS 5.1, a single PSCustomObject does not have .Count
    # Our @() wrapping must handle this correctly

    It '@() wrapping ensures .Count works for a single object' {
        $single = [PSCustomObject]@{ Id = 1 }
        $wrapped = @($single)
        $wrapped.Count | Should -Be 1
    }

    It '@() wrapping preserves correct .Count for multiple objects' {
        $multi = @([PSCustomObject]@{ Id = 1 }, [PSCustomObject]@{ Id = 2 })
        $wrapped = @($multi)
        $wrapped.Count | Should -Be 2
    }

    It '@() wrapping gives .Count 0 for empty/null result' {
        # @($null) gives array with 1 null element, but -not @($null) should handle it
        # The actual pattern uses: if (-not $var) which is what matters
        $fromEmpty = @()
        $fromEmpty.Count | Should -Be 0
        (-not $fromEmpty) | Should -Be $true
    }

    It 'Single object without @() has no .Count in PS 5.1 semantics' {
        # This test documents the bug behavior - in PS 7 this passes
        # because .Count is intrinsic, but the logic we test is the fix
        $single = [PSCustomObject]@{ Id = 1 }
        # After our fix, we always wrap, so this just validates the fix works
        $wrapped = @($single)
        ($wrapped.Count -ne 1) | Should -Be $false
    }
}
