package org.oneticket.gateway.config

import org.springframework.boot.context.properties.ConfigurationProperties
import java.net.URI
import java.time.Duration

@ConfigurationProperties(prefix = "oneticket.gateway")
data class GatewayProperties(
    val services: Services,
    val timeouts: Timeouts,
) {
    data class Services(
        val catalogue: URI,
        val inventoryOrders: URI,
        val ticketing: URI,
        val payments: URI,
    ) {
        init {
            mapOf(
                "catalogue" to catalogue,
                "inventory-orders" to inventoryOrders,
                "ticketing" to ticketing,
                "payments" to payments,
            ).forEach { (name, uri) ->
                require(uri.scheme in setOf("http", "https") && !uri.host.isNullOrBlank()) {
                    "oneticket.gateway.services.$name must be an absolute http(s) URL with a host, was '$uri'"
                }
            }
        }
    }

    data class Timeouts(
        val connect: Duration,
        val read: Duration,
    ) {
        init {
            require(!connect.isNegative && !connect.isZero) { "oneticket.gateway.timeouts.connect must be > 0" }
            require(read > connect) { "oneticket.gateway.timeouts.read must be > connect" }
        }
    }
}
