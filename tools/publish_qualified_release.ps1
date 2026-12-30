# Invoked only by the explicit, successful main qualification workflow.
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
$sha = $env:SOURCE_SHA
if ($env:GITHUB_EVENT_NAME -cne "workflow_dispatch" -or $env:GITHUB_REF -cne "refs/heads/main" -or
    $sha -cnotmatch '^[0-9a-f]{40}$' -or $sha -cne $env:GITHUB_SHA) {
    throw "Only the explicitly selected main commit can be published."
}
$checkout = git rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $checkout -cne $sha) { throw "Checkout SHA mismatch." }
$repo = $env:GITHUB_REPOSITORY
if ($repo -cne "sebia1993/Netcheck-Center") { throw "Unexpected release repository." }
function AssertCurrentMain {
    $headSha = gh api "repos/$repo/git/ref/heads/main" --jq ".object.sha"
    if ($LASTEXITCODE -ne 0 -or $headSha -cne $sha) { throw "main moved or cannot be verified." }
}

$version = "1.10.0"
$tag = "v$version"
$exe = "NetcheckCenter.exe"
$sum = "$exe.sha256"
$notes = "docs/releases/$tag.md"
$actual = (Get-FileHash $exe -Algorithm SHA256).Hash
$expected = (Get-Content $sum -Raw).Trim()
$info = Get-Content -LiteralPath 'NetcheckCenter.build.json' -Raw | ConvertFrom-Json
$file = Get-Item -LiteralPath $exe
if ($expected -notmatch '^[0-9a-fA-F]{64}$' -or $actual -ne $expected -or
    $info.sha256 -cne $actual -or $file.Length -lt 1000000) {
    throw "Windows installer checksum or size mismatch."
}
if ($info.version -cne $version -or $info.commit -cne $sha -or
    $info.product -cne 'NetcheckCenter' -or $info.app_id -cne '969A3027-D721-4F84-B212-D82FEEBF6D33' -or
    $file.VersionInfo.FileVersion -cne "$version.0" -or $file.VersionInfo.Comments -cne $sha -or
    $file.VersionInfo.ProductName -cne 'Netcheck Center') {
    throw "Packaged identity, version or SHA does not match the candidate."
}
Write-Host "Windows installer SHA-256: $actual"
if (-not (Test-Path $notes -PathType Leaf)) { throw "Release notes missing." }
$releaseNotes = Join-Path $env:RUNNER_TEMP 'netcheck-release-notes.md'
Get-Content -LiteralPath $notes -Raw -Encoding utf8 | Set-Content -LiteralPath $releaseNotes -Encoding utf8
Add-Content -LiteralPath $releaseNotes -Encoding utf8 -Value ("Checksum SHA-256 " + $actual)

# Create-only Git ref: any existing ref or API failure aborts. Never move a tag.
AssertCurrentMain
gh api --method POST "repos/$repo/git/refs" -f "ref=refs/tags/$tag" -f "sha=$sha" --silent
if ($LASTEXITCODE -ne 0) { throw "Tag creation refused; existing references were not modified." }
gh release create $tag $exe --repo $repo --verify-tag --draft --title "Netcheck Center $tag" --notes-file $releaseNotes
if ($LASTEXITCODE -ne 0) { throw "Release draft creation failed; do not overwrite the reserved tag." }
$draft = gh release view $tag --repo $repo --json isDraft,isPrerelease,assets | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or -not $draft.isDraft -or $draft.isPrerelease -or
    @($draft.assets).Count -ne 1 -or $draft.assets[0].name -cne $exe) {
    throw "Release draft metadata or assets are incomplete."
}
$verifyDir = Join-Path $env:RUNNER_TEMP ("netcheck-download-" + [guid]::NewGuid().ToString("N"))
gh release download $tag --repo $repo --pattern $exe --dir $verifyDir
if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath (Join-Path $verifyDir $exe)).Hash -cne $actual) {
    throw "The uploaded installer differs from the tested EXE. Draft retained."
}
AssertCurrentMain
$tagSha = gh api "repos/$repo/git/ref/tags/$tag" --jq ".object.sha"
if ($LASTEXITCODE -ne 0 -or $tagSha -cne $sha) { throw "Release tag SHA diverged." }
gh release edit $tag --repo $repo --draft=false --latest
if ($LASTEXITCODE -ne 0) { throw "Formal release publication failed." }
$release = gh api "repos/$repo/releases/latest" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $release.tag_name -cne $tag -or $release.draft -or $release.prerelease -or
    @($release.assets).Count -ne 1 -or $release.assets[0].name -cne $exe -or
    $release.assets[0].digest -ine "sha256:$actual") {
    throw "Latest public stable release or its assets could not be verified."
}
Write-Host $release.html_url
