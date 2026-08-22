using JWTAuthentication.Entities;
using JWTAuthentication.Entities.Models;

namespace JWTAuthentication.Services
{
    public interface IAuthSerives
    {
        Task<User?> RegisterAsync(UserDto request);
        Task<string?> LoginAsync(UserDto request);
    }
}
