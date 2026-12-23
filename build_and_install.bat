@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

echo ============================================================
echo   Сборка disk-smi v2.1.0 и установка в %LOCALAPPDATA%\Programs\disk-smi
echo ============================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [ОШИБКА] Python не найден в PATH. Установите Python 3.9+ с python.org.
    pause
    exit /b 1
)

echo [1/4] Создание временного виртуального окружения (.build_venv)...
python -m venv .build_venv
if errorlevel 1 (
    echo [ОШИБКА] Не удалось создать venv.
    pause
    exit /b 1
)

echo [2/4] Установка зависимостей (psutil, rich, pyinstaller)...
".build_venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
".build_venv\Scripts\python.exe" -m pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo [ОШИБКА] Не удалось установить зависимости.
    pause
    exit /b 1
)

echo [3/4] Сборка одиночного файла dist\disk-smi.exe...
".build_venv\Scripts\pyinstaller.exe" --clean --noconfirm disk-smi.spec
if errorlevel 1 (
    echo [ОШИБКА] Ошибка сборки PyInstaller.
    pause
    exit /b 1
)

if not exist "dist\disk-smi.exe" (
    echo [ОШИБКА] Файл dist\disk-smi.exe не найден после сборки.
    pause
    exit /b 1
)

echo.
echo [OK] Успешно собрано: %CD%\dist\disk-smi.exe
echo.

set "INSTALL_DIR=%LOCALAPPDATA%\Programs\disk-smi"
set /p DO_INSTALL="Обновить %INSTALL_DIR% и проверить PATH пользователя? [Y/n]: "
if /i "!DO_INSTALL!"=="n" goto :cleanup

echo [4/4] Установка в %INSTALL_DIR% и проверка PATH...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
copy /y "dist\disk-smi.exe" "%INSTALL_DIR%\disk-smi.exe" >nul
if errorlevel 1 (
    echo [ОШИБКА] Не удалось скопировать exe. Закройте работающий disk-smi.exe и повторите.
    pause
    exit /b 1
)
if exist "README.md" copy /y "README.md" "%INSTALL_DIR%\README.md" >nul

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$dir = '%INSTALL_DIR%';" ^
  "$userPath = [Environment]::GetEnvironmentVariable('Path', 'User');" ^
  "$entries = @(); if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ -ne '' } };" ^
  "if ($entries -notcontains $dir) {" ^
  "  $newPath = ($entries + $dir) -join ';';" ^
  "  [Environment]::SetEnvironmentVariable('Path', $newPath, 'User');" ^
  "  Write-Host '[OK] Путь добавлен в User PATH:' $dir -ForegroundColor Green;" ^
  "} else {" ^
  "  Write-Host '[OK] Путь уже присутствует в User PATH:' $dir -ForegroundColor Cyan;" ^
  "}"

:cleanup
echo.
set /p CLEAN_TEMP="Удалить временные папки сборки (.build_venv, build)? [Y/n]: "
if /i not "!CLEAN_TEMP!"=="n" (
    rmdir /s /q ".build_venv" 2>nul
    rmdir /s /q "build" 2>nul
)

echo.
echo ============================================================
echo   Готово! Новые команды v2.1.0:
echo     disk-smi --optimize --dry-run
echo     disk-smi --optimize
echo     disk-smi C:\ --frag --workers 16
echo ============================================================
pause
