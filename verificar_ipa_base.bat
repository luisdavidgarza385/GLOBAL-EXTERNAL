@echo off
echo ============================================
echo Verificando IPA base de GitHub Release
echo ============================================
echo.
echo Descargando IPA base...
curl -L -o "C:\Users\luisd\Downloads\STAR_HACKS_v4_MEDIA_verificar.ipa" "https://github.com/luisdavidgarza385/GLOBAL-EXTERNAL-IOS/releases/download/v4-media/STAR_HACKS_v4_MEDIA.ipa"
echo.
echo Renombrando a ZIP...
copy "C:\Users\luisd\Downloads\STAR_HACKS_v4_MEDIA_verificar.ipa" "C:\Users\luisd\Downloads\STAR_HACKS_v4_MEDIA_verificar.zip"
echo.
echo Descomprimiendo...
powershell -Command "Expand-Archive -Path 'C:\Users\luisd\Downloads\STAR_HACKS_v4_MEDIA_verificar.zip' -DestinationPath 'C:\Users\luisd\Downloads\STAR_HACKS_IPA_VERIFICAR' -Force"
echo.
echo ============================================
echo Verificando dylibs...
echo ============================================
dir "C:\Users\luisd\Downloads\STAR_HACKS_IPA_VERIFICAR\Payload\*.app\*.dylib" /B
echo.
echo ============================================
echo Presiona cualquier tecla para cerrar
echo ============================================
pause
