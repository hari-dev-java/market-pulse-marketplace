package marketplaces.backend.backendrestapi.config.security.middleware;

import marketplaces.backend.backendrestapi.config.security.constants.SecurityConstants;
import marketplaces.backend.backendrestapi.restapi.src.system.user.UserRepository;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.SignatureException;

import org.apache.commons.lang3.StringUtils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.List;
import java.util.stream.Collectors;

public class JwtAuthorizationFilter extends BasicAuthenticationFilter {

    private static final Logger log =
            LoggerFactory.getLogger(JwtAuthorizationFilter.class);

    private final UserRepository userRepository;

    public JwtAuthorizationFilter(
            AuthenticationManager authenticationManager,
            UserRepository userRepository) {

        super(authenticationManager);
        this.userRepository = userRepository;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain) throws IOException, ServletException {

        String header =
                request.getHeader(SecurityConstants.TOKEN_HEADER);

        if (header == null ||
                !header.startsWith(SecurityConstants.TOKEN_PREFIX)) {

            chain.doFilter(request, response);
            return;
        }

        Authentication authentication =
                getUsernamePasswordAuthentication(request);

        if (authentication != null) {

            SecurityContextHolder.getContext()
                    .setAuthentication(authentication);
        }

        chain.doFilter(request, response);
    }

    private Authentication getUsernamePasswordAuthentication(
            HttpServletRequest request) {

        String header =
                request.getHeader(SecurityConstants.TOKEN_HEADER);

        if (StringUtils.isEmpty(header)) {
            return null;
        }

        try {

            byte[] signingKey =
                    SecurityConstants.JWT_SECRET.getBytes(StandardCharsets.UTF_8);

            String token =
                    header.substring(SecurityConstants.TOKEN_PREFIX.length());

            Jws<Claims> parsedToken =
                    Jwts.parser()
                            .setSigningKey(signingKey)
                            .requireIssuer(SecurityConstants.TOKEN_ISSUER)
                            .requireAudience(SecurityConstants.TOKEN_AUDIENCE)
                            .parseClaimsJws(token);

            String username =
                    parsedToken.getBody().getSubject();

            List<?> roles =
                    parsedToken.getBody().get("rol", List.class);

            if (StringUtils.isEmpty(username) || roles == null) {
                return null;
            }

            Collection<SimpleGrantedAuthority> authorities =
                    roles.stream()
                            .filter(String.class::isInstance)
                            .map(role -> new SimpleGrantedAuthority((String) role))
                            .collect(Collectors.toList());

            return new UsernamePasswordAuthenticationToken(
                    username,
                    null,
                    authorities
            );

        } catch (ExpiredJwtException e) {

            log.warn("JWT expired: {}", e.getMessage());

        } catch (UnsupportedJwtException e) {

            log.warn("Unsupported JWT: {}", e.getMessage());

        } catch (MalformedJwtException e) {

            log.warn("Malformed JWT: {}", e.getMessage());

        } catch (SignatureException e) {

            log.warn("Invalid JWT signature: {}", e.getMessage());

        } catch (IllegalArgumentException e) {

            log.warn("Invalid JWT: {}", e.getMessage());
        }

        return null;
    }
}