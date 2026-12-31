package dev.revssh.android.shizuku

import android.os.Parcel

/** Production BinderParcel backed by real android.os.Parcel. */
class AndroidBinderParcel(private val parcel: Parcel) : BinderParcel {
    internal val underlyingParcel: Parcel get() = parcel

    override fun writeInterfaceToken(token: String) { parcel.writeInterfaceToken(token) }
    override fun enforceInterface(token: String) { parcel.enforceInterface(token) }
    override fun writeString(value: String?) { parcel.writeString(value) }
    override fun readString(): String? = parcel.readString()
    override fun writeInt(value: Int) { parcel.writeInt(value) }
    override fun readInt(): Int = parcel.readInt()
    override fun writeNoException() { parcel.writeNoException() }
    override fun readException() { parcel.readException() }
    override fun recycle() { runCatching { parcel.recycle() } }

    companion object {
        fun obtain(): AndroidBinderParcel = AndroidBinderParcel(Parcel.obtain())
        fun wrap(existing: Parcel): AndroidBinderParcel = AndroidBinderParcel(existing)
    }
}
