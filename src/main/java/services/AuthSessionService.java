package services;

import java.util.UUID;

import com.google.cloud.datastore.Datastore;
import com.google.cloud.datastore.Entity;
import com.google.cloud.datastore.Key;
import com.google.cloud.datastore.LongValue;

import util.AuthToken;

public class AuthSessionService {

    public record AuthValidationResult(String error, AuthToken session) {

        public boolean hasError() {
            return error != null;
        }
    }

    private AuthSessionService() {
    }

    public static void save(Datastore datastore, AuthToken token) {
        Key tokenKey = datastore.newKeyFactory().setKind("AuthToken").newKey(token.tokenId);
        Entity tokenEntity = Entity.newBuilder(tokenKey)
                .set("username", token.username)
                .set("role", token.role)
                .set("issuedAt", LongValue.newBuilder(token.issuedAt).build())
                .set("expiresAt", LongValue.newBuilder(token.expiresAt).build())
                .build();
        datastore.put(tokenEntity);
    }

    public static AuthValidationResult validate(Datastore datastore, AuthToken token) {
        if (checkToken(token) != null) {
            return new AuthValidationResult("INVALID_TOKEN", null);
        }

        Entity tokenEntity = findToken(datastore, token.tokenId);
        if (!hasTokenFields(tokenEntity)) {
            return new AuthValidationResult("INVALID_TOKEN", null);
        }

        AuthToken storedToken = readToken(token.tokenId, tokenEntity);
        if (expired(storedToken)) {
            return new AuthValidationResult("TOKEN_EXPIRED", null);
        }

        return new AuthValidationResult(null, storedToken);
    }

    private static String checkToken(AuthToken token) {
        if (token == null) {
            return "Token is missing.";
        }
        if (blank(token.tokenId) || blank(token.username) || blank(token.role)) {
            return "Token must include tokenId, username and role.";
        }
        try {
            UUID.fromString(token.tokenId);
        } catch (IllegalArgumentException e) {
            return "Token id must valid.";
        }
        if (token.issuedAt <= 0 || token.expiresAt <= 0 || token.expiresAt <= token.issuedAt) {
            return "Token time is invalid.";
        }
        return null;
    }

    private static Entity findToken(Datastore datastore, String tokenId) {
        Key tokenKey = datastore.newKeyFactory().setKind("AuthToken").newKey(tokenId);
        return datastore.get(tokenKey);
    }

    private static boolean hasTokenFields(Entity tokenEntity) {
        return tokenEntity != null
                && tokenEntity.contains("username")
                && tokenEntity.contains("role")
                && tokenEntity.contains("issuedAt")
                && tokenEntity.contains("expiresAt");
    }

    private static AuthToken readToken(String tokenId, Entity tokenEntity) {
        AuthToken storedToken = new AuthToken();
        storedToken.tokenId = tokenId;
        storedToken.username = tokenEntity.getString("username");
        storedToken.role = tokenEntity.getString("role");
        storedToken.issuedAt = tokenEntity.getLong("issuedAt");
        storedToken.expiresAt = tokenEntity.getLong("expiresAt");
        return storedToken;
    }

    private static boolean expired(AuthToken token) {
        return System.currentTimeMillis() / 1000 > token.expiresAt;
    }

    private static boolean blank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
