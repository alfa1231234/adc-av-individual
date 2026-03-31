package util.response;

public final class ApiErrorMessage {

    private ApiErrorMessage() {
    }

    public static String forStatus(String status) {
        return switch (status) {
            case "INVALID_CREDENTIALS" -> "The username-password pair is not valid";
            case "USER_ALREADY_EXISTS" -> "Error in creating an account because the username already exists";
            case "USER_NOT_FOUND" -> "The username referred in the operation doesn't exist in registered accounts";
            case "INVALID_TOKEN" -> "The operation is called with an invalid token (wrong format for example)";
            case "TOKEN_EXPIRED" -> "The operation is called with a token that is expired";
            case "UNAUTHORIZED" -> "The operation is not allowed for the user role";
            case "INVALID_INPUT" -> "The call is using input data not following the correct specification";
            case "FORBIDDEN" -> "The operation generated a forbidden error by other reason";
            default -> throw new IllegalArgumentException("Unknown API error status: " + status);
        };
    }
}
