package org.oneticket.gateway

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ProblemDetail
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke   // abilita http { ... }
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.access.AccessDeniedHandler
import org.springframework.security.web.csrf.CookieCsrfTokenRepository
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.cors.UrlBasedCorsConfigurationSource
import tools.jackson.databind.ObjectMapper
import java.net.URI

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.web.csrf.*
import org.springframework.util.StringUtils
import java.util.function.Supplier


@Configuration
class SecurityConfig ( private val objectMapper: ObjectMapper){

    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http {
            cors { }                                   // origini esatte, vedi sotto
            csrf {
                csrfTokenRequestHandler = SpaCsrfTokenRequestHandler()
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
                authorize("/actuator/health/**", permitAll)
                authorize("/bff/me", authenticated)
                authorize(anyRequest, denyAll)         // deny-by-default (p. 1022)
            }
            exceptionHandling {
                defaultAuthenticationEntryPointFor(
                    { req, res, _ ->
                        val problem = ProblemDetail.forStatusAndDetail(
                            HttpStatus.UNAUTHORIZED,
                            "Authentication is required"
                        ).apply {
                            title = "Unauthorized"
                            instance = URI.create(req.requestURI)
                        }
                        res.status = 401
                        res.contentType = MediaType.APPLICATION_PROBLEM_JSON_VALUE
                        objectMapper.writeValue(res.outputStream, problem)
                    },
                    PathPatternRequestMatcher.withDefaults().matcher("/api/**")
                )
                accessDeniedHandler = AccessDeniedHandler { req, res, _ ->
                    val problem = ProblemDetail.forStatusAndDetail(
                        HttpStatus.FORBIDDEN,
                        "Access denied"
                    ).apply {
                        title = "Forbidden"
                        instance = URI.create(req.requestURI)
                    }
                    res.status = 403
                    res.contentType = MediaType.APPLICATION_PROBLEM_JSON_VALUE
                    objectMapper.writeValue(res.outputStream, problem)
                }
            }
            oauth2Login { }
            oauth2Client { }                           // per il token exchange
        }
        return http.build()
    }

    @Bean
    fun corsConfigurationSource() = UrlBasedCorsConfigurationSource().apply {
        registerCorsConfiguration("/api/**", CorsConfiguration().apply {
            allowedOrigins = listOf("http://localhost:5173")
            allowedMethods = listOf("GET", "POST", "PUT", "PATCH", "DELETE")
            allowedHeaders = listOf("*")
            allowCredentials = true                    // serve per il cookie di sessione
        })
    }
}

private class SpaCsrfTokenRequestHandler : CsrfTokenRequestHandler {
    private val plain: CsrfTokenRequestHandler = CsrfTokenRequestAttributeHandler()
    private val xor: CsrfTokenRequestHandler = XorCsrfTokenRequestAttributeHandler()

    override fun handle(request: HttpServletRequest, response: HttpServletResponse, csrfToken: Supplier<CsrfToken>) {
        xor.handle(request, response, csrfToken)
        csrfToken.get()
    }

    override fun resolveCsrfTokenValue(request: HttpServletRequest, csrfToken: CsrfToken): String? {
        val headerValue = request.getHeader(csrfToken.headerName)
        return if (StringUtils.hasText(headerValue)) {
            plain.resolveCsrfTokenValue(request, csrfToken)
        } else {
            xor.resolveCsrfTokenValue(request, csrfToken)
        }
    }
}