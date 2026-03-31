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
import util.AuthToken;
import util.data.LoginData;
import util.request.LoginRequest;
import util.response.ApiErrorMessage;
import util.response.ApiOutput;
import util.response.TokenResponseData;

import com.google.gson.Gson;

import services.AuthSessionService;


@Path("/login")
@Produces(MediaType.APPLICATION_JSON + ";charset=utf-8")
public class LoginResource {

    /**
     * Logger Object
     */
    private static final Logger LOG = Logger.getLogger(LoginResource.class.getName());
    private static final Datastore datastore = DatastoreOptions.getDefaultInstance().getService();

    private final Gson g = new Gson();

    public LoginResource() {
    } // Nothing to be done here

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response doLogin(LoginRequest request) {
        if (request == null || request.input == null) {
            return errorResponse("INVALID_CREDENTIALS");
        }

        LoginData data = request.input;
        if (!isValidLoginData(data)) {
            return errorResponse("INVALID_CREDENTIALS");
        }

        LOG.fine("Attempt to login user: " + data.username);

        Key userKey = datastore.newKeyFactory().setKind("User").newKey(data.username);
        Entity user = datastore.get(userKey);
        if (user == null) {
            return errorResponse("USER_NOT_FOUND");
        }

        String hashedPassword = DigestUtils.sha512Hex(data.password);
        if (!hashedPassword.equals(user.getString("user_pwd"))) {
            return errorResponse("INVALID_CREDENTIALS");
        }

        AuthToken token = new AuthToken(data.username, user.getString("user_role"));
        AuthSessionService.save(datastore, token);
        return Response.ok()
                .entity(g.toJson(new ApiOutput<>("success", new TokenResponseData(token))))
                .build();
    }

    private boolean isValidLoginData(LoginData data) {
        return data != null
                && hasText(data.username)
                && data.username.contains("@")
                && hasText(data.password);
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
