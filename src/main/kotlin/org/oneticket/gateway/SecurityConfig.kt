package org.oneticket.gateway

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpMethod
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke   // abilita http { ... }
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.csrf.CookieCsrfTokenRepository
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.cors.UrlBasedCorsConfigurationSource

@Configuration
class SecurityConfig {

    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http {
            cors { }                                   // origini esatte, vedi sotto
            csrf {
                csrfTokenRepository = CookieCsrfTokenRepository.withHttpOnlyFalse()
                ignoringRequestMatchers("/api/v1/psp-events")   // webhook: niente cookie, si verifica la firma PSP
            }
            authorizeHttpRequests {
                authorize(HttpMethod.GET, "/api/v1/events", permitAll)
                authorize(HttpMethod.GET, "/api/v1/events/*", permitAll)
                authorize(HttpMethod.GET, "/api/v1/events/*/seat-map", permitAll)
                authorize(HttpMethod.GET, "/api/v1/events/*/seats", permitAll)
                authorize(HttpMethod.GET, "/api/v1/events/*/seats/*", permitAll)
                authorize(HttpMethod.GET, "/api/v1/venues", permitAll)
                authorize(HttpMethod.GET, "/api/v1/venues/*", permitAll)
                authorize(HttpMethod.POST, "/api/v1/psp-events", permitAll)
                authorize("/oauth2/**", permitAll)
                authorize("/login/**", permitAll)
                authorize("/api/v1/**", authenticated)
                authorize(anyRequest, denyAll)         // deny-by-default (p. 1022)
            }
            oauth2Login { }
            oauth2Client { }                           // per il token exchange
        }
        return http.build()
    }

    @Bean
    fun corsSource() = UrlBasedCorsConfigurationSource().apply {
        registerCorsConfiguration("/api/**", CorsConfiguration().apply {
            allowedOrigins = listOf("http://localhost:5173")
            allowedMethods = listOf("GET", "POST", "PUT", "PATCH", "DELETE")
            allowedHeaders = listOf("*")
            allowCredentials = true                    // serve per il cookie di sessione
        })
    }
}