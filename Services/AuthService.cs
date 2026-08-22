using JWTAuthentication.Data;
using JWTAuthentication.Entities;
using JWTAuthentication.Entities.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace JWTAuthentication.Services
{
    public class AuthService : IAuthSerives
    {

        private readonly UserDbContext context;
        private readonly IConfiguration configuration;
        public AuthService(UserDbContext _context , IConfiguration _configuration) {

            context = _context;
            configuration = _configuration;
        }

        public async Task<string?> LoginAsync(UserDto request)
        {
            var user = await context.Users.FirstOrDefaultAsync(u => u.Username == request.Username);

            if (user == null) {
                return null;
            }

            if (new PasswordHasher<User>().VerifyHashedPassword(user, user.PasswordHash, request.Password) == PasswordVerificationResult.Failed)
            {
                return null;
            }

            return CreateToken(user);
        }

        public async Task<User?> RegisterAsync(UserDto request)
        {

            if (await context.Users.AnyAsync(u => u.Username == request.Username)) {
                return null;
            }

            var user = new User();

            var hashedPasword = new PasswordHasher<User>().HashPassword(user, request.Password);

            user.Username = request.Username;
            user.PasswordHash = hashedPasword;

            context.Add(user);
            await context.SaveChangesAsync();

            return user;
        }

        private string CreateToken(User user)
        {

            var Claim = new List<Claim>
            {
                new Claim(ClaimTypes.Name,user.Username),
                new Claim(ClaimTypes.NameIdentifier,user.Id.ToString()),
                new Claim(ClaimTypes.Role,user.Role)
            };

            // configuration is injected in the constructor of the controller, so we can use it here to get the token key from appsettings.json
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(configuration.GetValue<string>("TokenDetails:SECURITYKEY")));

            // when using HmacSha512 we have to make sure that the key is at least 512 bits long,
            // so we have to use a long enough string in the appsettings.json file (key of at least 64 characters)
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha512Signature);

            var tokenDescriptor = new JwtSecurityToken(
                issuer: configuration.GetValue<string>("TokenDetails:Issuer"),
                audience: configuration.GetValue<string>("TokenDetails:Audience"),
                claims: Claim,
                expires: DateTime.Now.AddDays(1),
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(tokenDescriptor);
        }
    }
}
