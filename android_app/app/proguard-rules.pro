# Keep LanDesk protocol, services, and UI classes intact
-keep class space.hostnet.landesk.** { *; }

# OkHttp3 & okio optional platform dependencies
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn java.lang.invoke.**
-dontwarn javax.annotation.**

-keepattributes Signature,InnerClasses,EnclosingMethod,RuntimeVisibleAnnotations
-keep class org.json.** { *; }
