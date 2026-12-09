export TARGET = iphone:clang:latest:14.0
export ARCHS = arm64 arm64e
export DEBUG = 0
export ROOTLESS = 1

ifeq ($(ROOTLESS),1)
THEOS_PACKAGE_SCHEME = rootless
endif

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = GlobalExternal

GlobalExternal_FILES = Tweak.x SHLic.m
GlobalExternal_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
GlobalExternal_FRAMEWORKS = Foundation UIKit
GlobalExternal_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk
