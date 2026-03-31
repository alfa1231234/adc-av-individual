package util.request;

import java.util.Map;

import util.AuthToken;

public class ShowSessionsRequest {

    public Map<String, Object> input;
    public AuthToken token;

    public ShowSessionsRequest() {
    }
}
