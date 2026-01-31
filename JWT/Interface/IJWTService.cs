namespace JWT.Interface
{
    public interface IJWTService
    {
        string GenerateToken(ApplicationUser user, IList<string> roles);
    }
}
