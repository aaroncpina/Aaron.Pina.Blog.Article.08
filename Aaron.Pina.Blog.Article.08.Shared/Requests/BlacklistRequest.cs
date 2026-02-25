namespace Aaron.Pina.Blog.Article._08.Shared.Requests;

public record BlacklistRequest(Guid Jti, double AccessTokenExpiresIn);
