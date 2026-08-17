using JWTAuthentication.Entities;
using JWTAuthentication.Entities.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace JWTAuthentication.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthController(IConfiguration configuration) : ControllerBase
    {
        public static User user = new();

        [HttpPost("register")]
        public ActionResult<User> Register(UserDto request)
        {
            var hashedPasword = new PasswordHasher<User>().HashPassword(user, request.Password);

            user.Username = request.Username;
            user.PasswordHash = hashedPasword;

            return Ok(user);
        }

        [HttpPost("login")]

        public ActionResult<string> Login(UserDto request)
        {            
            if (user.Username != request.Username) {
                return BadRequest("User not exist's.");                
            }

            if (new PasswordHasher<User>().VerifyHashedPassword(user,user.PasswordHash,request.Password) == PasswordVerificationResult.Failed) {
                return BadRequest("Invalid Password");
            }

            string token = CreateToken(user);
            
            return Ok(token);
        }


        private string CreateToken(User user)
        {

            var Claim = new List<Claim>
            {
                new Claim(ClaimTypes.Name,user.Username)
            };

            // configuration is injected in the constructor of the controller, so we can use it here to get the token key from appsettings.json
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(configuration.GetValue<string>("TokenDetails:SECURITYKEY")));

            // when using HmacSha512 we have to make sure that the key is at least 512 bits long,
            // so we have to use a long enough string in the appsettings.json file (key of at least 64 characters)
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha512Signature);

            var tokenDescriptor = new JwtSecurityToken(
                issuer: configuration.GetValue<string>("TokenDetails:Issuer"),
                audience: configuration.GetValue<string>("TokenDetails:Audience "),
                claims: Claim,
                expires: DateTime.Now.AddDays(1),
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(tokenDescriptor);
        }

    }
}
