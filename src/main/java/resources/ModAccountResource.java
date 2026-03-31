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
import util.data.UpdateAccountInfo;
import util.data.UpdateAccountData;
import util.request.ModAccountRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.MessageData;

@Path("/modaccount")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class ModAccountResource {

    private static final Logger LOG = Logger.getLogger(ModAccountResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public ModAccountResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response updateAccount(ModAccountRequest request) {
        if (request == null || request.input == null || request.input.attributes == null) {
            return errorResponse("FORBIDDEN");
        }

        UpdateAccountData data = request.input;
        if (!isValidUpdateAccountData(data)) {
            return errorResponse("INVALID_INPUT");
        }

        AuthSessionService.AuthValidationResult auth = AuthSessionService.validate(datastore, request.token);
        if (auth.hasError()) {
            return errorResponse(auth.error());
        }
        AuthToken token = auth.session();

        Key targetKey = datastore.newKeyFactory().setKind("User").newKey(data.username);
        Entity targetUser = datastore.get(targetKey);
        if (targetUser == null) {
            return errorResponse("USER_NOT_FOUND");
        }

        String authorizationError = validateAuthorization(token, targetUser, data.username);
        if (authorizationError != null) {
            return authorizationResponse(authorizationError);
        }

        UpdateAccountInfo attributes = data.attributes;
        Entity updatedUser = Entity.newBuilder(targetUser)
                .set("user_phone", attributes.phone)
                .set("user_address", attributes.address)
                .build();
        datastore.put(updatedUser);

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success", new MessageData("Updated successfully"))))
                .build();
    }

    private String validateAuthorization(AuthToken token, Entity targetUser, String targetUsername) {
        if ("ADMIN".equals(token.role)) {
            return null;
        }
        if ("USER".equals(token.role)) {
            return token.username.equals(targetUsername) ? null : "UNAUTHORIZED";
        }
        if ("BOFFICER".equals(token.role)) {
            if (token.username.equals(targetUsername)) {
                return null;
            }
            return targetUser.contains("user_role") && "USER".equals(targetUser.getString("user_role"))
                    ? null
                    : "UNAUTHORIZED";
        }
        return "FORBIDDEN";
    }

    private Response authorizationResponse(String error) {
        if ("UNAUTHORIZED".equals(error)) {
            return errorResponse("UNAUTHORIZED");
        }
        return errorResponse("FORBIDDEN");
    }

    private boolean isNotBlank(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private boolean isValidUpdateAccountData(UpdateAccountData data) {
        return data != null
                && isNotBlank(data.username)
                && data.username.contains("@")
                && data.attributes != null
                && isNotBlank(data.attributes.phone)
                && isNotBlank(data.attributes.address);
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
