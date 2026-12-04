# Preserve Go/JNI boundary classes, JDK dynamic Proxy attributes, generics, and Play crash symbolication.
-keepattributes InnerClasses,Signature,Exceptions,EnclosingMethod,SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Preserve all JNI native entrypoints against stripping or renaming under R8 full mode.
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Preserve gomobile-generated Go <-> Java bridge classes, inner proxies, and callback interfaces.
-keep class mobilecore.** { *; }
-keepclassmembers class mobilecore.** { *; }
-keep interface mobilecore.** { *; }

-keep class go.** { *; }
-keepclassmembers class go.** { *; }
-keep interface go.** { *; }

# Preserve reflective Kotlin engine bridge.
-keep class com.netshaper.mobile.engine.GoMobileNetShaperEngine { *; }
-keep class com.netshaper.mobile.engine.GoMobileNetShaperEngine$Bindings { *; }

# Defensive keeps for manifest-instantiated Android components (supplements AAPT2 aapt_rules.txt).
-keep class com.netshaper.mobile.NetShaperApp { <init>(); }
-keep class com.netshaper.mobile.MainActivity { <init>(); }
-keep class com.netshaper.mobile.service.NetShaperForegroundService { <init>(); }
-keep class com.netshaper.mobile.service.NetShaperActionReceiver { <init>(); }

-dontwarn mobilecore.**
-dontwarn go.**
