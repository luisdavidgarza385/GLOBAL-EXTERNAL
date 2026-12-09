@echo off
cd C:\Users\luisd\Downloads
echo ============================================
echo Verificando dylibs en IPA descargado...
echo ============================================
echo.

if exist "STAR_HACKS_IPA_VERIFICAR" rd /s /q "STAR_HACKS_IPA_VERIFICAR"
if exist "STAR_HACKS_v4_MEDIA_verificar.zip" del "STAR_HACKS_v4_MEDIA_verificar.zip"

echo Descargando IPA base desde GitHub Release...
curl -L -o "STAR_HACKS_v4_MEDIA_verificar.ipa" "https://github.com/luisdavidgarza385/GLOBAL-EXTERNAL-IOS/releases/download/v4-media/STAR_HACKS_v4_MEDIA.ipa"
echo.

echo Copiando a ZIP...
copy "STAR_HACKS_v4_MEDIA_verificar.ipa" "STAR_HACKS_v4_MEDIA_verificar.zip"
echo.

echo Descomprimiendo...
powershell -Command "Expand-Archive -Path '.\STAR_HACKS_v4_MEDIA_verificar.zip' -DestinationPath '.\STAR_HACKS_IPA_VERIFICAR' -Force"
echo.

echo ============================================
echo DYLIBS encontrados:
echo ============================================
dir "STAR_HACKS_IPA_VERIFICAR\Payload\3106.app\*.dylib" /B
echo.

echo ============================================
echo Si aparecen GEMediaFX.dylib, GELic.dylib y LealAIM.dylib
echo entonces el IPA de GitHub SI tiene los dylibs.
echo ============================================
pause
