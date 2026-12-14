package marketplaces.backend.backendrestapi.config.security.config;

import marketplaces.backend.backendrestapi.config.security.actors.UserPrincipalDetailsService;
import marketplaces.backend.backendrestapi.config.security.constants.SecurityConstants;
import marketplaces.backend.backendrestapi.config.security.middleware.JwtAuthenticationFilter;
import marketplaces.backend.backendrestapi.config.security.middleware.JwtAuthorizationFilter;
import marketplaces.backend.backendrestapi.restapi.src.system.user.UserRepository;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;

import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;

import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
@EnableWebSecurity
public class SecurityConfiguration extends WebSecurityConfigurerAdapter {

    private final UserPrincipalDetailsService userPrincipalDetailsService;
    private final UserRepository userRepository;

    public SecurityConfiguration(
            UserPrincipalDetailsService userPrincipalDetailsService,
            UserRepository userRepository) {

        this.userPrincipalDetailsService = userPrincipalDetailsService;
        this.userRepository = userRepository;
    }

    @Override
    protected void configure(AuthenticationManagerBuilder auth) {

        auth.authenticationProvider(authenticationProvider());
    }

    @Override
    protected void configure(HttpSecurity http) throws Exception {

        http
                .csrf().disable()

                .sessionManagement()
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS)

                .and()

                .addFilter(new JwtAuthenticationFilter(authenticationManager()))

                .addFilter(new JwtAuthorizationFilter(
                        authenticationManager(),
                        userRepository
                ))

                .authorizeRequests()

                .antMatchers(
                        HttpMethod.POST,
                        SecurityConstants.AUTH_LOGIN_URL
                ).permitAll()

                .antMatchers("/sys/users/**")
                .hasAuthority("ACCESS_READ")

                .antMatchers("/sys/packs/**")
                .hasRole("ADMIN")

                .anyRequest()
                .authenticated();
    }

    @Bean
    @Override
    public AuthenticationManager authenticationManagerBean() throws Exception {

        return super.authenticationManagerBean();
    }

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {

        DaoAuthenticationProvider provider =
                new DaoAuthenticationProvider();

        provider.setPasswordEncoder(passwordEncoder());

        provider.setUserDetailsService(userPrincipalDetailsService);

        return provider;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {

        return new BCryptPasswordEncoder();
    }
}