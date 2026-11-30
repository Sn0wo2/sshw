const { execFileSync } = require("node:child_process")
const { createHash } = require("node:crypto")
const { mkdirSync, readFileSync, writeFileSync } = require("node:fs")
const { join, resolve } = require("node:path")
const { pathToFileURL } = require("node:url")

if (process.platform !== "win32" || !process.env.LOCALAPPDATA) {
  throw new Error("Scoop development installs require Windows and LOCALAPPDATA")
}

const dir = join(process.env.LOCALAPPDATA, "sshw-dev", "scoop")
const exe = join(dir, "sshw-dev.exe")
const manifest = join(dir, "sshw-dev.json")
const version = `0.0.0-dev.${Date.now()}`
mkdirSync(dir, { recursive: true })
execFileSync("go", ["build", "-o", exe, "./cmd/sshw"], {
  cwd: resolve(__dirname, ".."),
  stdio: "inherit",
})
writeFileSync(manifest, JSON.stringify({
  version,
  description: "Local sshw development build",
  url: pathToFileURL(exe).href,
  hash: createHash("sha256").update(readFileSync(exe)).digest("hex"),
  bin: "sshw-dev.exe",
}, null, 2))

execFileSync("powershell.exe", ["-NoProfile", "-Command", `
  $ErrorActionPreference = 'Stop'
  $scoop = (Get-Command scoop.ps1 -ErrorAction Stop).Source
  $prefix = & $scoop prefix sshw-dev
  if ($prefix -and (Test-Path -LiteralPath $prefix)) {
    & $scoop uninstall sshw-dev
    if (Test-Path -LiteralPath $prefix) { throw 'Could not uninstall sshw-dev' }
  }
  & $scoop install $env:SSHW_DEV_MANIFEST
  $prefix = & $scoop prefix sshw-dev
  if (!$prefix -or !(Test-Path -LiteralPath (Join-Path $prefix 'sshw-dev.exe'))) {
    throw 'Could not install sshw-dev'
  }
`], {
  env: { ...process.env, SSHW_DEV_MANIFEST: manifest },
  stdio: "inherit",
})
