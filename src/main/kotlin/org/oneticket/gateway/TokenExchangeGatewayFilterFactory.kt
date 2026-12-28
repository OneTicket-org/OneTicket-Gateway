package org.oneticket.gateway

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletRequestWrapper
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.stereotype.Component
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.RestClient
import org.springframework.web.filter.OncePerRequestFilter
import java.util.Collections
import java.util.Enumeration

@Component
class TokenExchangeFilter(
    private val authorizedClientServiceProvider: ObjectProvider<OAuth2AuthorizedClientService>,
    @Value("\${spring.security.oauth2.client.provider.keycloak.token-uri:http://localhost:8080/realms/oneticket/protocol/openid-connect/token}") private val tokenUri: String,
    @Value("\${spring.security.oauth2.client.registration.keycloak.client-id:gateway}") private val clientId: String,
    @Value("\${spring.security.oauth2.client.registration.keycloak.client-secret:gateway-secret}") private val clientSecret: String
) : OncePerRequestFilter() {

    private val restClient = RestClient.create()

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val audience = resolveAudience(request.requestURI)
        val auth = SecurityContextHolder.getContext().authentication as? OAuth2AuthenticationToken

        if (audience == null || auth == null) {
            filterChain.doFilter(request, response)
            return
        }

        val authorizedClientService = authorizedClientServiceProvider.ifAvailable
        val client = authorizedClientService?.loadAuthorizedClient<OAuth2AuthorizedClient>(
            auth.authorizedClientRegistrationId,
            auth.name
        )
        if (client == null) {
            filterChain.doFilter(request, response)
            return
        }

        val exchangedToken = exchangeToken(client.accessToken.tokenValue, audience)
        val wrapped = object : HttpServletRequestWrapper(request) {
            override fun getHeader(name: String): String? =
                if (name.equals(HttpHeaders.AUTHORIZATION, ignoreCase = true)) "Bearer $exchangedToken"
                else super.getHeader(name)

            override fun getHeaders(name: String): Enumeration<String> =
                if (name.equals(HttpHeaders.AUTHORIZATION, ignoreCase = true))
                    Collections.enumeration(listOf("Bearer $exchangedToken"))
                else super.getHeaders(name)

            override fun getHeaderNames(): Enumeration<String> = Collections.enumeration(
                super.getHeaderNames().toList()
                    .filterNot { it.equals(HttpHeaders.AUTHORIZATION, true) } + HttpHeaders.AUTHORIZATION
            )
        }
        filterChain.doFilter(wrapped, response)
    }

    private fun resolveAudience(path: String): String? = when {
        path.startsWith("/api/v1/events") || path.startsWith("/api/v1/venues") -> "catalogue"
        path.startsWith("/api/v1/holds") || path.startsWith("/api/v1/orders") -> "inventory-orders"
        path.startsWith("/api/v1/tickets") -> "ticketing"
        else -> null
    }

    private fun exchangeToken(subjectToken: String, audience: String): String {
        val form = LinkedMultiValueMap<String, String>().apply {
            add("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
            add("client_id", clientId)
            add("client_secret", clientSecret)
            add("subject_token", subjectToken)
            add("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
            add("audience", audience)
        }

        val response = restClient.post()
            .uri(tokenUri)
            .contentType(MediaType.APPLICATION_FORM_URLENCODED)
            .body(form)
            .retrieve()
            .body(Map::class.java)

        return response?.get("access_token") as? String
            ?: error("Token exchange failed: missing access_token")
    }
}
