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

import util.AuthToken;
import util.request.ShowUsersRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.UserProfile;
import util.response.UsersResponseData;
import services.AuthSessionService;

@Path("/showusers")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class ShowUsersResource {

    private static final Logger LOG = Logger.getLogger(ShowUsersResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public ShowUsersResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response showUsers(ShowUsersRequest request) {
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

        if (!"ADMIN".equals(token.role) && !"BOFFICER".equals(token.role)) {
            return errorResponse("UNAUTHORIZED");
        }

        LOG.fine("Listing users for requester: " + token.username);

        List<UserProfile> users = new ArrayList<>();
        QueryResults<Entity> results = datastore.run(EntityQuery.newEntityQueryBuilder().setKind("User").build());
        while (results.hasNext()) {
            Entity user = results.next();
            if (!user.contains("user_role")) {
                LOG.warning("Skipping user without role: " + user.getKey().getName());
                continue;
            }
            users.add(new UserProfile(user.getKey().getName(), user.getString("user_role")));
        }

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success", new UsersResponseData(users))))
                .build();
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
