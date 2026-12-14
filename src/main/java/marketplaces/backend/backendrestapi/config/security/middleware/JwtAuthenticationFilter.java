package marketplaces.backend.backendrestapi.config.security.middleware;

import marketplaces.backend.backendrestapi.config.security.actors.LoginViewModel;
import marketplaces.backend.backendrestapi.config.security.actors.UserPrincipal;
import marketplaces.backend.backendrestapi.config.security.constants.SecurityConstants;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

public class JwtAuthenticationFilter extends UsernamePasswordAuthenticationFilter {

    private final AuthenticationManager authenticationManager;

    public JwtAuthenticationFilter(AuthenticationManager authenticationManager) {

        this.authenticationManager = authenticationManager;

        setFilterProcessesUrl(SecurityConstants.AUTH_LOGIN_URL);
    }

    @Override
    public Authentication attemptAuthentication(
            HttpServletRequest request,
            HttpServletResponse response) {

        try {

            LoginViewModel credentials =
                    new ObjectMapper().readValue(
                            request.getInputStream(),
                            LoginViewModel.class
                    );

            UsernamePasswordAuthenticationToken authenticationToken =
                    new UsernamePasswordAuthenticationToken(
                            credentials.getUsername(),
                            credentials.getPassword()
                    );

            return authenticationManager.authenticate(authenticationToken);

        } catch (IOException e) {

            throw new RuntimeException("Unable to read login request", e);
        }
    }

    @Override
    protected void successfulAuthentication(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain,
            Authentication authResult) throws IOException, ServletException {

        UserPrincipal principal =
                (UserPrincipal) authResult.getPrincipal();

        Collection<? extends GrantedAuthority> authorities =
                principal.getAuthorities();

        List<String> roles = authorities.stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        byte[] signingKey =
                SecurityConstants.JWT_SECRET.getBytes(java.nio.charset.StandardCharsets.UTF_8);

        String token = Jwts.builder()
                .signWith(
                        Keys.hmacShaKeyFor(signingKey),
                        SignatureAlgorithm.HS512
                )
                .setHeaderParam("typ", SecurityConstants.TOKEN_TYPE)
                .setIssuer(SecurityConstants.TOKEN_ISSUER)
                .setAudience(SecurityConstants.TOKEN_AUDIENCE)
                .setSubject(principal.getUsername())
                .setExpiration(
                        new Date(
                                System.currentTimeMillis()
                                        + SecurityConstants.EXPIRATION_TIME
                        )
                )
                .claim("rol", roles)
                .compact();

        response.addHeader(
                SecurityConstants.TOKEN_HEADER,
                SecurityConstants.TOKEN_PREFIX + token
        );

        response.setStatus(HttpServletResponse.SC_OK);
    }
}