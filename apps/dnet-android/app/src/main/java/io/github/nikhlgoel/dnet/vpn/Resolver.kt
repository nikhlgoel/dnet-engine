package io.github.nikhlgoel.dnet.vpn

import android.net.DnsResolver
import android.net.Network
import android.os.CancellationSignal
import android.system.ErrnoException
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.LocalDNSTransport
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Names the local network answers (for sites the person sends around the tunnel, and the server's own name), asked
 * through Android's resolver on the phone's network.
 */
class Resolver(private val network: () -> Network?) : LocalDNSTransport {
    private val executor = Executors.newCachedThreadPool()

    override fun raw(): Boolean = true

    override fun exchange(context: ExchangeContext, message: ByteArray) {
        val network = network() ?: throw IllegalStateException("there is no network")
        val cancel = CancellationSignal()
        context.onCancel { cancel.cancel() }
        val done = CountDownLatch(1)
        DnsResolver.getInstance().rawQuery(
            network, message, DnsResolver.FLAG_EMPTY, executor, cancel,
            object : DnsResolver.Callback<ByteArray> {
                override fun onAnswer(answer: ByteArray, rcode: Int) {
                    if (rcode == 0) context.rawSuccess(answer) else context.errorCode(rcode)
                    done.countDown()
                }

                override fun onError(error: DnsResolver.DnsException) {
                    fail(context, error)
                    done.countDown()
                }
            },
        )
        await(done)
    }

    override fun lookup(context: ExchangeContext, network: String, domain: String) {
        val on = network() ?: throw IllegalStateException("there is no network")
        val cancel = CancellationSignal()
        context.onCancel { cancel.cancel() }
        val done = CountDownLatch(1)
        val callback = object : DnsResolver.Callback<Collection<InetAddress>> {
            override fun onAnswer(answer: Collection<InetAddress>, rcode: Int) {
                if (rcode == 0) context.success(answer.mapNotNull { it.hostAddress }.joinToString("\n"))
                else context.errorCode(rcode)
                done.countDown()
            }

            override fun onError(error: DnsResolver.DnsException) {
                fail(context, error)
                done.countDown()
            }
        }
        val type = when {
            network.endsWith("4") -> DnsResolver.TYPE_A
            network.endsWith("6") -> DnsResolver.TYPE_AAAA
            else -> null
        }
        if (type == null) {
            DnsResolver.getInstance().query(on, domain, DnsResolver.FLAG_EMPTY, executor, cancel, callback)
        } else {
            DnsResolver.getInstance().query(on, domain, type, DnsResolver.FLAG_EMPTY, executor, cancel, callback)
        }
        await(done)
    }

    private fun fail(context: ExchangeContext, error: DnsResolver.DnsException) {
        val cause = error.cause
        // 2 is SERVFAIL: the answer when the system only says it could not.
        if (cause is ErrnoException) context.errnoCode(cause.errno) else context.errorCode(2)
    }

    private fun await(done: CountDownLatch) {
        if (!done.await(10, TimeUnit.SECONDS)) throw IllegalStateException("the name lookup took too long")
    }
}
