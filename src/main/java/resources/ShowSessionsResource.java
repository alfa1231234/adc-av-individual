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
import com.google.cloud.datastore.QueryResults;
import com.google.gson.Gson;

import services.AuthSessionService;
import util.AuthToken;
import util.request.ShowSessionsRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.SessionProfile;
import util.response.SessionsResponse;

@Path("/showauthsessions")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class ShowSessionsResource {

    private static final Logger LOG = Logger.getLogger(ShowSessionsResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public ShowSessionsResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response listSessions(ShowSessionsRequest request) {
        if (request == null || request.input == null) {
            return errorResponse("FORBIDDEN");
        }

        if (!request.input.isEmpty()) {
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

        List<SessionProfile> sessions = new ArrayList<>();
        QueryResults<Entity> results = datastore.run(EntityQuery.newEntityQueryBuilder().setKind("AuthToken").build());
        long now = System.currentTimeMillis() / 1000;
        while (results.hasNext()) {
            Entity session = results.next();
            if (!isValidSessionEntity(session)) {
                LOG.warning("Skipping malformed token entity: " + session.getKey().getName());
                continue;
            }
            if (session.getLong("expiresAt") <= now) {
                continue;
            }
            sessions.add(new SessionProfile(
                    session.getKey().getName(),
                    session.getString("username"),
                    session.getString("role"),
                    session.getLong("expiresAt")));
        }

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success", new SessionsResponse(sessions))))
                .build();
    }

    private boolean isValidSessionEntity(Entity session) {
        return session.contains("username")
                && session.contains("role")
                && session.contains("issuedAt")
                && session.contains("expiresAt");
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
