package util;

import java.util.UUID;

public class AuthToken {

    public static final long EXPIRATION_TIME = 15 * 60; // 15 minutes in seconds

    public String tokenId;
    public String username;
    public String role;
    public long issuedAt;
    public long expiresAt;

    public AuthToken() {
    }

    public AuthToken(String username, String role) {
        this.tokenId = UUID.randomUUID().toString();
        this.username = username;
        this.role = role;
        this.issuedAt = System.currentTimeMillis() / 1000;
        this.expiresAt = this.issuedAt + EXPIRATION_TIME;
    }
}
