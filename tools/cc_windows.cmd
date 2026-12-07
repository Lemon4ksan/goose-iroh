:: SPDX-License-Identifier: Apache-2.0
:: Copyright (c) 2026 Lemon4ksan

@echo off
if not "%GOOSE_NO_CLUTCH%"=="1" (
    where clutch >nul 2>&1
    if not errorlevel 1 (
        clutch %*
        exit /b %errorlevel%
    )
)
call "%~dp0gcc_noavx.cmd" %*
