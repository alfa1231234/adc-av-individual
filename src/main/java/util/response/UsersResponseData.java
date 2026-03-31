package util.response;

import java.util.List;

public class UsersResponseData {

    public List<UserProfile> users;

    public UsersResponseData(List<UserProfile> users) {
        this.users = users;
    }
}
