package dev.revssh.android.shizuku

/**
 * Minimal Parcel seam so UserService wire codec and RawAdbManagerGateway can be
 * verified end-to-end in pure JVM unit tests without Robolectric/Parcel.obtain().
 */
interface BinderParcel {
    fun writeInterfaceToken(token: String)
    fun enforceInterface(token: String)
    fun writeString(value: String?)
    fun readString(): String?
    fun writeInt(value: Int)
    fun readInt(): Int
    fun writeNoException()
    fun readException()
    fun recycle()
}
