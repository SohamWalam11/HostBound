# Rebuilds tests/fixtures/components/*.wasm from the guests in src/bin.
# Requires: rustup target add wasm32-wasip2
Set-Location $PSScriptRoot
cargo build --release --target wasm32-wasip2
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$out = Join-Path $PSScriptRoot "..\fixtures\components"
New-Item -ItemType Directory -Force $out | Out-Null
Get-ChildItem "src\bin\*.rs" | Where-Object { $_.BaseName -notin "write_zeroes", "empty_writes" } | ForEach-Object {
    Copy-Item "target\wasm32-wasip2\release\$($_.BaseName).wasm" (Join-Path $out "$($_.BaseName).wasm")
}
# The hostile components ship inside the wasm-hostile crate.
$hostile = Join-Path $PSScriptRoot "..\..\wasm-hostile\src\components"
New-Item -ItemType Directory -Force $hostile | Out-Null
foreach ($n in "write_zeroes", "empty_writes") {
    Copy-Item "target\wasm32-wasip2\release\$n.wasm" (Join-Path $hostile "$n.wasm")
}
