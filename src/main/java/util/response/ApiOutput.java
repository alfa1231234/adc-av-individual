package util.response;

public class ApiOutput<T> {

    public String status;
    public T data;

    public ApiOutput(String status, T data) {
        this.status = status;
        this.data = data;
    }
}
