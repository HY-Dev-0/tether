@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "RESOURCES_DIR=%SCRIPT_DIR%.."
set "APP_EXECUTABLE=%RESOURCES_DIR%\..\Tether.exe"
if not exist "%APP_EXECUTABLE%" (
  echo Bundled Tether executable not found at %APP_EXECUTABLE% 1>&2
  exit /b 1
)

if not defined PASEO_TEST_APP_NAME set "PASEO_TEST_APP_NAME=Tether"
if not defined PASEO_HOME (
  if "%TETHER_DEV%"=="1" (
    set "PASEO_HOME=%USERPROFILE%\.tether-dev"
  ) else (
    set "PASEO_HOME=%USERPROFILE%\.tether"
  )
)

set "TETHER_DIR=%RESOURCES_DIR%\tether"
if not defined PASEO_EXT_SSH_ENTRY (
  if exist "%TETHER_DIR%\dist\host\index.js" set "PASEO_EXT_SSH_ENTRY=%TETHER_DIR%\dist\host\index.js"
)
if not defined PASEO_EXT_PLUGIN_DIRS (
  if exist "%TETHER_DIR%\plugin\paseo-plugin.json" set "PASEO_EXT_PLUGIN_DIRS=%TETHER_DIR%\plugin"
)
if not defined RTMUXD_LOCAL_BIN (
  if exist "%TETHER_DIR%\dist\rtmuxd-x86_64-unknown-linux-musl" set "RTMUXD_LOCAL_BIN=%TETHER_DIR%\dist\rtmuxd-x86_64-unknown-linux-musl"
)

set "ELECTRON_RUN_AS_NODE=1"
set "PASEO_NODE_ENV=production"
set "PASEO_CLI=%~f0"
set "RUNNER_PATH=%RESOURCES_DIR%\app.asar.unpacked\dist\daemon\node-entrypoint-runner.js"
set "BOOTSTRAP_PATH=%TETHER_DIR%\tether-bootstrap.cjs"
set "CLI_ENTRYPOINT=%RESOURCES_DIR%\app.asar\node_modules\@getpaseo\cli\dist\index.js"
if exist "%BOOTSTRAP_PATH%" (
  "%APP_EXECUTABLE%" --disable-warning=DEP0040 "%RUNNER_PATH%" node-script "%BOOTSTRAP_PATH%" --tether-cli "%CLI_ENTRYPOINT%" %*
) else (
  "%APP_EXECUTABLE%" --disable-warning=DEP0040 "%RUNNER_PATH%" node-script "%CLI_ENTRYPOINT%" %*
)
exit /b %errorlevel%
