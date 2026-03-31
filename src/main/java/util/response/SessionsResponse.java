package util.response;

import java.util.List;

public class SessionsResponse {

    public List<SessionProfile> sessions;

    public SessionsResponse(List<SessionProfile> sessions) {
        this.sessions = sessions;
    }
}
