package io.github.nikhlgoel.dnet.vpn

/** T264 - how fast a session has gone, from one report a second. */
class Speed {
    /** The fastest second, down and up together, in bytes. */
    var peak = 0L
        private set
    private var sum = 0L
    private var busy = 0L

    /** The mean of the seconds in which something was moving: idle time would only drag it to nothing. */
    val average: Long get() = if (busy == 0L) 0 else sum / busy

    fun add(down: Long, up: Long) {
        val both = down + up
        if (both > peak) peak = both
        if (both >= MOVING) {
            sum += both
            busy++
        }
    }

    fun clear() {
        peak = 0
        sum = 0
        busy = 0
    }

    private companion object {
        /** Below this a second is only the connection keeping itself alive. */
        const val MOVING = 10_000L
    }
}
