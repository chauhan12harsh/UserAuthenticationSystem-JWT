using JWTAuthentication.Entities;
using JWTAuthentication.Entities.Models;

namespace JWTAuthentication.Services
{
    public interface IAuthServices
    {
        Task<User?> RegisterAsync(UserDto request);
        Task<TokenResponseDto?> LoginAsync(UserDto request);
        Task<TokenResponseDto?> RefreshTokenAsync(RefreshTokenRequestDto request);
    }
}
