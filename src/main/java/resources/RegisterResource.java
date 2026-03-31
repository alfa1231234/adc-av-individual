package resources;

import java.util.logging.Logger;

import org.apache.commons.codec.digest.DigestUtils;

import jakarta.ws.rs.Produces;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import com.google.gson.Gson;

import com.google.cloud.Timestamp;
import com.google.cloud.datastore.Key;
import com.google.cloud.datastore.Entity;
import com.google.cloud.datastore.Datastore;
import com.google.cloud.datastore.DatastoreOptions;

import util.data.RegisterData;
import util.request.RegisterRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.UserProfile;

@Path("/createaccount")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class RegisterResource {

    private static final Logger LOG = Logger.getLogger(RegisterResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();


    public RegisterResource() {
    }    // Default constructor, nothing to do

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response registerUserV1(RegisterRequest request) {
        if (request == null || request.input == null) {
            return errorResponse("INVALID_INPUT");
        }

        RegisterData data = request.input;
        if (!isValidRegisterData(data)) {
            return errorResponse("INVALID_INPUT");
        }

        LOG.fine("Attempt to register user: " + data.username);

        Key userKey = datastore.newKeyFactory().setKind("User").newKey(data.username);
        Entity existingUser = datastore.get(userKey);
        if (existingUser != null) {
            return errorResponse("USER_ALREADY_EXISTS");
        }

        Entity user = Entity.newBuilder(userKey)
                .set("user_pwd", DigestUtils.sha512Hex(data.password))
                .set("user_phone", data.phone)
                .set("user_address", data.address)
                .set("user_role", data.role.name())
                .set("user_creation_time", Timestamp.now())
                .build();
        datastore.put(user);
        Entity savedUser = datastore.get(userKey);
        if (savedUser == null) {
            LOG.warning("User was not found after put(): " + data.username);
        }
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success",
                        new UserProfile(data.username, data.role.name()))))
                .build();
    }

    private boolean isValidRegisterData(RegisterData data) {
        return data != null
                && hasText(data.username)
                && data.username.contains("@")
                && hasText(data.password)
                && hasText(data.confirmation)
                && data.password.equals(data.confirmation)
                && hasText(data.phone)
                && hasText(data.address)
                && data.role != null;
    }

    private boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private Response errorResponse(String error) {
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>(error, ApiErrorMessage.forStatus(error))))
                .build();
    }
}
