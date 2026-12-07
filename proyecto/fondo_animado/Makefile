ARCHS = arm64
TARGET = iphone:clang:latest:15.0

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = SHParticleBg
SHParticleBg_FILES = Tweak.x
SHParticleBg_CFLAGS = -fobjc-arc
SHParticleBg_FRAMEWORKS = Foundation UIKit QuartzCore

include $(THEOS_MAKE_PATH)/tweak.mk
