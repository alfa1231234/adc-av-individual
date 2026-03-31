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
import util.data.ChangeUserRoleData;
import util.request.ChangeUserRoleRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.MessageData;

@Path("/changeuserrole")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class ChangeUserRoleResource {

    private static final Logger LOG = Logger.getLogger(ChangeUserRoleResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public ChangeUserRoleResource() {
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response changeUserRole(ChangeUserRoleRequest request) {
        if (request == null || request.input == null) {
            return errorResponse("FORBIDDEN");
        }

        ChangeUserRoleData data = request.input;
        if (!isValidChangeUserRoleData(data)) {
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

        Entity updatedUser = Entity.newBuilder(targetUser)
                .set("user_role", data.newRole.name())
                .build();
        datastore.put(updatedUser);
        updateActiveTokenRoles(data.username, data.newRole.name());

        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success",
                        new MessageData("Role updated successfully"))))
                .build();
    }

    private void updateActiveTokenRoles(String username, String newRole) {
        QueryResults<Entity> results = datastore.run(EntityQuery.newEntityQueryBuilder()
                .setKind("AuthToken")
                .setFilter(PropertyFilter.eq("username", username))
                .build());

        List<Entity> updatedTokens = new ArrayList<>();
        long now = System.currentTimeMillis() / 1000;
        while (results.hasNext()) {
            Entity tokenEntity = results.next();
            if (!isValidSessionEntity(tokenEntity) || tokenEntity.getLong("expiresAt") <= now) {
                continue;
            }
            Entity updatedToken = Entity.newBuilder(tokenEntity)
                    .set("role", newRole)
                    .build();
            updatedTokens.add(updatedToken);
        }

        if (!updatedTokens.isEmpty()) {
            datastore.put(updatedTokens.toArray(Entity[]::new));
        }
    }

    private boolean isValidSessionEntity(Entity session) {
        return session.contains("username")
                && session.contains("role")
                && session.contains("issuedAt")
                && session.contains("expiresAt");
    }

    private boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private boolean isValidChangeUserRoleData(ChangeUserRoleData data) {
        return data != null
                && !isBlank(data.username)
                && data.username.contains("@")
                && data.newRole != null;
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
