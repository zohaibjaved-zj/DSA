[app]
title = DSA Signer
package.name = dsasigner
package.domain = org.zohaib
source.dir = .
source.include_exts = py,json
source.exclude_dirs = tests,tools,docs,.github,bin,.buildozer
version = 1.0.0
requirements = python3,kivy==2.3.0,pyjnius,android,androidstorage4kivy
orientation = portrait
fullscreen = 0
android.permissions = READ_EXTERNAL_STORAGE,WRITE_EXTERNAL_STORAGE
android.api = 33
android.minapi = 24
android.archs = arm64-v8a, armeabi-v7a
android.accept_sdk_license = True

[buildozer]
log_level = 2
warn_on_root = 1
