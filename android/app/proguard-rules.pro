# Truster Android ProGuard / R8 keep rules
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod
-keep class com.truster.android.model.** { *; }
-keep class com.truster.android.dpc.TrusterDeviceAdminReceiver { *; }
-keep class org.bouncycastle.crypto.signers.Ed25519Signer { *; }
-keep class org.bouncycastle.crypto.params.Ed25519PublicKeyParameters { *; }
-dontwarn org.bouncycastle.**
