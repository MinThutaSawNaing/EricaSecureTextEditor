# Keep JNI bridge methods called from native liberica_storage.so
-keep class com.erica.secureeditor.crypto.EricaNativeBridge {
    native <methods>;
}
