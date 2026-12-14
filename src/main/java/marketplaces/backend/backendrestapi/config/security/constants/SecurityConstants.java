package marketplaces.backend.backendrestapi.config.security.constants;

public final class SecurityConstants {

    private SecurityConstants() {
    }

    // Login URL
    public static final String AUTH_LOGIN_URL = "/api/authenticate";

    // JWT signing key (replace with a newly generated secret)
    public static final String JWT_SECRET =
            "REPLACE_WITH_A_NEW_SECRET_OF_AT_LEAST_64_BYTES_FOR_HS512";

    // JWT token defaults
    public static final String TOKEN_HEADER = "Authorization";
    public static final String TOKEN_PREFIX = "Bearer ";
    public static final String TOKEN_TYPE = "JWT";

    public static final String TOKEN_ISSUER = "secure-api";
    public static final String TOKEN_AUDIENCE = "secure-app";

    // 10 days
    public static final int EXPIRATION_TIME = 864_000_000;
}