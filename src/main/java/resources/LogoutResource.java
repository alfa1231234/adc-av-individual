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
import util.data.LogoutData;
import util.request.LogoutRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.MessageData;

@Path("/logout")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class LogoutResource {

    private static final Logger LOG = Logger.getLogger(LogoutResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public LogoutResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response logout(LogoutRequest request) {
        if (request == null || request.input == null || request.token == null) {
            return errorResponse("FORBIDDEN");
        }

        LogoutData data = request.input;
        if (!isValidUsername(data.username)) {
            return errorResponse("FORBIDDEN");
        }

        AuthSessionService.AuthValidationResult auth = AuthSessionService.validate(datastore, request.token);
        if (auth.hasError()) {
            return errorResponse(auth.error());
        }
        AuthToken token = auth.session();

        if (!"ADMIN".equals(token.role) && !token.username.equals(data.username)) {
            return errorResponse("UNAUTHORIZED");
        }

        deleteSessionsForUsername(data.username);

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success", new MessageData("Logout successful"))))
                .build();
    }

    private void deleteSessionsForUsername(String username) {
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

    private boolean isValidUsername(String username) {
        return username != null && !username.isBlank() && username.contains("@");
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
