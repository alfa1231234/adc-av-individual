package resources;

import java.util.logging.Logger;

import org.apache.commons.codec.digest.DigestUtils;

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
import util.data.ChangePwdData;
import util.request.ChangePwdRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.MessageData;

@Path("/changeuserpwd")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class ChangeUserPwdResource {

    private static final Logger LOG = Logger.getLogger(ChangeUserPwdResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public ChangeUserPwdResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response changePassword(ChangePwdRequest request) {
        if (request == null || request.input == null) {
            return errorResponse("FORBIDDEN");
        }

        ChangePwdData data = request.input;
        if (!isValidChangePasswordData(data)) {
            return errorResponse("FORBIDDEN");
        }

        AuthSessionService.AuthValidationResult auth = AuthSessionService.validate(datastore, request.token);
        if (auth.hasError()) {
            return errorResponse(auth.error());
        }
        AuthToken token = auth.session();

        if (!token.username.equals(data.username)) {
            return errorResponse("UNAUTHORIZED");
        }

        Key targetUserKey = datastore.newKeyFactory().setKind("User").newKey(data.username);
        Entity targetUser = datastore.get(targetUserKey);
        if (targetUser == null || !targetUser.contains("user_pwd")) {
            return errorResponse("FORBIDDEN");
        }

        String oldPasswordHash = DigestUtils.sha512Hex(data.oldPassword);
        if (!oldPasswordHash.equals(targetUser.getString("user_pwd"))) {
            return errorResponse("INVALID_CREDENTIALS");
        }

        Entity updatedUser = Entity.newBuilder(targetUser)
                .set("user_pwd", DigestUtils.sha512Hex(data.newPassword))
                .build();
        datastore.put(updatedUser);

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success",
                        new MessageData("Password changed successfully"))))
                .build();
    }

    private boolean isNotBlank(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private boolean isValidChangePasswordData(ChangePwdData data) {
        return data != null
                && isNotBlank(data.username)
                && data.username.contains("@")
                && isNotBlank(data.oldPassword)
                && isNotBlank(data.newPassword);
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
