package io.github.nikhlgoel.dnet

import org.json.JSONObject

/** The shared Rust logic (crates/dnet-mobile). Everything that reads an invite or builds the tunnel's settings. */
object Core {
    init {
        System.loadLibrary("dnet_mobile")
    }

    private external fun call(command: String, args: String): String

    /** Ask, and get the fields of the answer. A refusal is thrown with its sentence. */
    fun ask(command: String, args: JSONObject = JSONObject()): JSONObject {
        val reply = JSONObject(call(command, args.toString()))
        if (!reply.optBoolean("ok")) throw Refused(reply.optString("reason", "Something went wrong."))
        return reply
    }
}

/** A refusal in words a person can read. */
class Refused(reason: String) : Exception(reason)
