package util.response;

import util.AuthToken;

public class TokenResponseData {

    public AuthToken token;

    public TokenResponseData(AuthToken token) {
        this.token = token;
    }
}
