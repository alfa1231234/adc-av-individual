package resources;

import java.util.logging.Logger;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import com.google.cloud.datastore.Datastore;
import com.google.cloud.datastore.DatastoreOptions;
import com.google.cloud.datastore.Entity;
import com.google.cloud.datastore.Key;
import com.google.gson.Gson;

import services.AuthSessionService;
import util.AuthToken;
import util.data.GetUserRoleData;
import util.request.GetUserRoleRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.UserProfile;

@Path("/showuserrole")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class ShowUserRoleResource {

    private static final Logger LOG = Logger.getLogger(ShowUserRoleResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public ShowUserRoleResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response getUserRole(GetUserRoleRequest request) {
        if (request == null || request.input == null || request.token == null) {
            return errorResponse("FORBIDDEN");
        }

        GetUserRoleData data = request.input;
        if (!isValidUsername(data.username)) {
            return errorResponse("FORBIDDEN");
        }

        AuthSessionService.AuthValidationResult auth = AuthSessionService.validate(datastore, request.token);
        if (auth.hasError()) {
            return errorResponse(auth.error());
        }
        AuthToken token = auth.session();

        if (!"ADMIN".equals(token.role) && !"BOFFICER".equals(token.role)) {
            return errorResponse("UNAUTHORIZED");
        }

        Key targetUserKey = datastore.newKeyFactory().setKind("User").newKey(data.username);
        Entity targetUser = datastore.get(targetUserKey);
        if (targetUser == null) {
            return errorResponse("USER_NOT_FOUND");
        }
        if (!targetUser.contains("user_role")) {
            return errorResponse("FORBIDDEN");
        }

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success",
                        new UserProfile(data.username, targetUser.getString("user_role")))))
                .build();
    }

    private boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private boolean isValidUsername(String username) {
        return !isBlank(username) && username.contains("@");
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
