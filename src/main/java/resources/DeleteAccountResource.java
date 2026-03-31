package resources;

import java.util.ArrayList;
import java.util.List;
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
import com.google.cloud.datastore.EntityQuery;
import com.google.cloud.datastore.Key;
import com.google.cloud.datastore.QueryResults;
import com.google.cloud.datastore.StructuredQuery.PropertyFilter;
import com.google.gson.Gson;

import services.AuthSessionService;
import util.AuthToken;
import util.data.DeleteAccountData;
import util.request.DeleteAccountRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.MessageData;

@Path("/deleteaccount")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class DeleteAccountResource {

    private static final Logger LOG = Logger.getLogger(DeleteAccountResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public DeleteAccountResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response deleteAccount(DeleteAccountRequest request) {
        if (request == null || request.input == null) {
            return errorResponse("FORBIDDEN");
        }

        DeleteAccountData data = request.input;
        if (!isValidUsername(data.username)) {
            return errorResponse("FORBIDDEN");
        }

        AuthSessionService.AuthValidationResult auth = AuthSessionService.validate(datastore, request.token);
        if (auth.hasError()) {
            return errorResponse(auth.error());
        }
        AuthToken token = auth.session();

        if (!"ADMIN".equals(token.role)) {
            return errorResponse("UNAUTHORIZED");
        }

        Key targetUserKey = datastore.newKeyFactory().setKind("User").newKey(data.username);
        Entity targetUser = datastore.get(targetUserKey);
        if (targetUser == null) {
            return errorResponse("USER_NOT_FOUND");
        }

        deleteUserTokens(data.username);
        datastore.delete(targetUserKey);

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success",
                        new MessageData("Account deleted successfully"))))
                .build();
    }

    private void deleteUserTokens(String username) {
        QueryResults<Entity> results = datastore.run(EntityQuery.newEntityQueryBuilder()
                .setKind("AuthToken")
                .setFilter(PropertyFilter.eq("username", username))
                .build());

        List<Key> tokenKeys = new ArrayList<>();
        while (results.hasNext()) {
            tokenKeys.add(results.next().getKey());
        }

        if (!tokenKeys.isEmpty()) {
            datastore.delete(tokenKeys.toArray(Key[]::new));
        }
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
