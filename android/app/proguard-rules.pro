# Keep JNI bridge methods called from native liberica_storage.so
-keep class com.erica.secureeditor.crypto.EricaNativeBridge {
    native <methods>;
}

# Keep WebView @JavascriptInterface callbacks in R8 release builds
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
