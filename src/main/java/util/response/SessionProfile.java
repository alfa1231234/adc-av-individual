package util.response;

public class SessionProfile {

    public String tokenId;
    public String username;
    public String role;
    public long expiresAt;

    public SessionProfile(String tokenId, String username, String role, long expiresAt) {
        this.tokenId = tokenId;
        this.username = username;
        this.role = role;
        this.expiresAt = expiresAt;
    }
}
